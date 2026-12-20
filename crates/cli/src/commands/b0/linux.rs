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
use prx_sd_realtime::ebpf::loader::{GOV_RECOVERED, MemService, MemServiceConfig, TaintService};
use prx_sd_realtime::ebpf::{Copier, TaintMaps, TaintOptions, TaintRuntime, probe};
use prx_sd_realtime::liveness::source_liveness;
use prx_sd_realtime::memory::{ContentTrust, MemEvent, MemScanSink};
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

/// How long [`Running::start`] waits for stage 1 (loading BPF objects and attaching components).
const START_WAIT: Duration = Duration::from_secs(120);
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
    /// Never use `fmod_ret` refusal (a kernel where it misbehaves): set by
    /// `PRX_SD_B0_NO_FMOD_RET=1` in the service's environment.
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
            disable_fmod_ret: std::env::var_os("PRX_SD_B0_NO_FMOD_RET").is_some_and(|v| v == "1"),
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
    /// The tree cgroups (the stop worker freezes and kills through them).
    pub cgroup: CgroupLayout,
    /// The test scope; `None` in production.
    pub scope_cgroup: Option<PathBuf>,
    /// The network programs, once the network component attached (held
    /// here: the skeleton is not `Send`, the components are).
    pub net: Option<prx_sd_realtime::ebpf::NetRuntime>,
    /// What rule K gets from B0 (identities, governed trees, the tree stop),
    /// once the stop component attached.
    pub rule_k: Option<prx_sd_realtime::rule_k::B0RuleK>,
    /// The tree stop, once the stop component attached (rule M asks it).
    pub stop: Option<prx_sd_realtime::stop::StopHandle>,
    /// Finished stops, for the restore after a rule M stop (taken by the
    /// versioning component).
    pub stop_reports: Option<mpsc::Receiver<prx_sd_realtime::stop::StopReport<std::os::fd::OwnedFd>>>,
    /// The object sets resolved against the host, as last loaded (tier 2
    /// answers set accesses from it through group B).
    pub set_plan: Option<Arc<prx_sd_trust::setmap::KernelPlan>>,
    /// The interpreter grammars the kernel words number, once the entry
    /// component attached (the snap image thread words its files with it).
    pub grammar: Option<Arc<prx_sd_trust::interp::GrammarTable>>,
    /// What the service shares with the monitor (its file scanner).
    pub shared: Arc<Shared>,
    /// What each governed tree started from, as the P1 thread found it (the
    /// program a refusal notice offers to trust).
    pub origins: super::sendprompt::Origins,
}

/// One registered layer.
pub type Component = Box<dyn B0Component<B0Context>>;

/// The layers of default protection, in start order.
pub fn registered_components() -> Vec<Component> {
    vec![
        Box::new(EntryComponent::default()),
        Box::new(SetsComponent::default()),
        Box::new(StopComponent::default()),
        Box::new(super::versioning::VersioningComponent::default()),
        Box::new(NetComponent::default()),
        Box::new(OriginComponent::default()),
        Box::new(SelfProtComponent::default()),
        Box::new(ProgramsComponent::default()),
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
    rule_k: Option<prx_sd_realtime::rule_k::B0RuleK>,
}

impl Running {
    /// Starts the worker and waits for stage 1 (programs loaded, table
    /// calibrated, components attached). An error, or tier off, leaves
    /// default protection off.
    pub fn start(config: Config, shared: Arc<Shared>, components: Vec<Component>) -> Result<Self> {
        let (stamp, liveness) = source_liveness(false);
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::channel::<Result<Option<prx_sd_realtime::rule_k::B0RuleK>>>();
        let handle = std::thread::Builder::new()
            .name("b0-service".into())
            .spawn(move || {
                let _stamp = stamp;
                match Worker::stage1(&config, shared, components) {
                    Ok(mut worker) => {
                        let _ = ready_tx.send(Ok(worker.ctx.rule_k.clone()));
                        worker.run(&cmd_rx);
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                    }
                }
            })
            .context("spawn the B0 worker")?;
        match ready_rx.recv_timeout(START_WAIT) {
            Ok(Ok(rule_k)) => Ok(Self {
                cmd: cmd_tx,
                handle: Some(handle),
                liveness,
                rule_k,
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

    /// What rule K gets from B0; `None` when the tree stop did not start.
    pub fn rule_k(&self) -> Option<prx_sd_realtime::rule_k::B0RuleK> {
        self.rule_k.clone()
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
pub(super) struct KernelWriteGen(pub(super) TaintMaps);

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

/// The homes of the system's users (`/etc/passwd`).
fn system_homes() -> Vec<PathBuf> {
    Homes::system().homes.into_iter().map(PathBuf::from).collect()
}

// ── Snap images from the store ─────────────────────────────────────────────

/// How often the worker looks for newly verified snap images.
const IMAGES_EVERY: Duration = Duration::from_secs(1);

struct ImageJob {
    image: taint::VerifiedImage,
    maps: TaintMaps,
    grammar: Option<Arc<prx_sd_trust::interp::GrammarTable>>,
}

struct ImageDone {
    fs: u32,
    mount: PathBuf,
    walked: super::images::Walked,
    trusted: u64,
    failed: u64,
}

/// The thread that trusts the code files of verified snap images (design
/// 1.1 `package-verified`, Lead decision 2026-12-15), off the worker: a
/// large image takes seconds to walk.
struct ImageWorker {
    jobs: mpsc::Sender<ImageJob>,
    done: mpsc::Receiver<ImageDone>,
    /// Filesystem numbers already handed on (numbers are never reused).
    walked: HashSet<u32>,
    last: Instant,
}

impl ImageWorker {
    fn spawn() -> Result<Self> {
        let (jobs, job_rx) = mpsc::channel::<ImageJob>();
        let (done_tx, done) = mpsc::channel::<ImageDone>();
        std::thread::Builder::new()
            .name("b0-images".into())
            .spawn(move || {
                let sets = effective_sets();
                while let Ok(job) = job_rx.recv() {
                    let dev = (job.image.kdev >> 20, job.image.kdev & 0x000f_ffff);
                    let (mut trusted, mut failed) = (0u64, 0u64);
                    let walked = super::images::code_files(&job.image.mount, dev, &sets, |file, path, bits| {
                        let word = job
                            .grammar
                            .as_ref()
                            .map_or_else(|| u32::from(bits), |g| g.kernel_word(path, bits));
                        match job.maps.trust_image_file(file, word) {
                            Ok(_) => trusted += 1,
                            Err(e) => {
                                failed += 1;
                                tracing::debug!(path = %path.display(), "snap image file not trusted: {e:#}");
                            }
                        }
                    });
                    let done = ImageDone {
                        fs: job.image.fs,
                        mount: job.image.mount,
                        walked,
                        trusted,
                        failed,
                    };
                    if done_tx.send(done).is_err() {
                        break;
                    }
                }
            })
            .context("spawn the B0 image thread")?;
        Ok(Self {
            jobs,
            done,
            walked: HashSet::new(),
            last: Instant::now().checked_sub(IMAGES_EVERY).unwrap_or_else(Instant::now),
        })
    }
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
    // The files of verified snap images are trusted by the image thread, not the index.
    let images: HashSet<u32> = maps.verified_images().iter().map(|i| i.fs).collect();
    for key in plan.remove.iter().filter(|k| !images.contains(&k.fs)) {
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
    trust_self_exe(ctx);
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

/// Trusts the running `sd` binary (`/proc/self/exe`) in `trusted_inode` when
/// it passes the install trust boundary (regular file, root-owned, not group-
/// or world-writable). Without this, an `/usr/local/bin/sd` install restarted
/// by systemd while `selfprot` is pinned in absent mode is marked
/// `PT_UNTRUSTED` on exec and refused `bpf()` with `-EPERM`.
fn trust_self_exe(ctx: &B0Context) {
    let Ok(file) = File::open("/proc/self/exe") else {
        return;
    };
    let Ok(md) = file.metadata() else {
        return;
    };
    if !md.is_file() || md.uid() != 0 || md.mode() & 0o022 != 0 {
        return;
    }
    let maps = ctx.runtime.maps();
    if maps.file_trusted(&file, 0).ok() == Some(true) {
        return;
    }
    let Ok(snap) = maps.write_snapshot(&file) else {
        return;
    };
    if let Err(e) = maps.trust_file(
        &file,
        &snap,
        taint::TrustClass::PackageVerified,
        0,
        taint::TRUST_ANY_UID,
    ) {
        let _ = maps.release_reservation(&snap);
        tracing::warn!("self-binary trust load failed: {e:#}");
    } else {
        tracing::info!("self binary trusted in kernel map");
    }
}

/// Checks a small set of base system binaries right after activation and logs
/// the first failing field if root would treat any of them as untrusted.
fn self_check_system_trust(ctx: &B0Context) {
    let maps = ctx.runtime.maps();
    let mut ok_count = 0usize;
    let mut checked = 0usize;
    for path in [
        "/usr/bin/true",
        "/bin/sh",
        "/usr/bin/date",
        "/usr/bin/su",
        "/usr/bin/dpkg",
    ] {
        let p = Path::new(path);
        if !p.exists() {
            continue;
        }
        checked += 1;
        let file = match File::open(p) {
            Ok(f) => f,
            Err(e) => {
                tracing::warn!(path, "post-activation trust self-check: open failed: {e}");
                continue;
            }
        };
        match maps.file_trusted(&file, 0) {
            Ok(true) => {
                ok_count += 1;
                continue;
            }
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(path, "post-activation trust self-check: file_trusted error: {e:#}");
                continue;
            }
        }
        let Ok(md) = file.metadata() else {
            tracing::warn!(path, "post-activation trust self-check: fstat failed");
            continue;
        };
        let (major, minor) = taint::dev_major_minor(md.dev());
        let kdev = taint::kernel_dev(major, minor);
        let fs_entry = maps.fs_entry(kdev).ok().flatten();
        let notrust = maps.notrust_reason(kdev).map(taint::NotrustReason::code);
        let key = maps.object_key(&file).ok().flatten();
        let stored_prov = ctx
            .table
            .identity(&file)
            .ok()
            .and_then(|id| ctx.store.provenance(&id).ok().flatten());
        let Some(key) = key else {
            tracing::warn!(
                path,
                kdev,
                ?fs_entry,
                ?notrust,
                stored_trust = ?stored_prov.as_ref().map(|r| (r.trust, r.reason)),
                "post-activation trust self-check: untrusted (no kernel object_key)"
            );
            continue;
        };
        if fs_entry.is_none_or(|e| e.flags & taint::FS_NOTRUST != 0) {
            tracing::warn!(
                path,
                %key,
                kdev,
                ?fs_entry,
                ?notrust,
                "post-activation trust self-check: untrusted (FS_NOTRUST or missing fs_entry)"
            );
            continue;
        }
        let tv = maps.trusted(&key).ok().flatten();
        let Some(tv) = tv else {
            tracing::warn!(
                path,
                %key,
                stored_trust = ?stored_prov.as_ref().map(|r| (r.trust, r.reason)),
                "post-activation trust self-check: untrusted (absent from trusted_inode)"
            );
            continue;
        };
        let ctime_ns = md.ctime().saturating_mul(1_000_000_000).saturating_add(md.ctime_nsec());
        let size = md.size();
        let wgen_state = maps.wgen_state().ok();
        let current_wgen = maps.write_gen_of(&key).ok();
        let reason = if tv.class == taint::TrustClass::Untrusted {
            "tv.class == Untrusted"
        } else if tv.ctime_ns != ctime_ns {
            "ctime_ns mismatch"
        } else if tv.size != size {
            "size mismatch"
        } else if wgen_state.is_none_or(|st| tv.wgen < st.floor) {
            "wgen below floor"
        } else if current_wgen != Some(tv.wgen) {
            "wgen mismatch"
        } else {
            "uid or image_mark mismatch"
        };
        tracing::warn!(
            path,
            %key,
            reason,
            ?tv,
            fstat_ctime_ns = ctime_ns,
            fstat_size = size,
            ?wgen_state,
            ?current_wgen,
            "post-activation trust self-check: untrusted"
        );
    }
    if ok_count == checked && checked > 0 {
        tracing::info!(checked, "post-activation trust self-check passed");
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
    mem: MemService,
    mem_events: mpsc::Receiver<MemEvent>,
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
    images: ImageWorker,
}

impl Worker {
    fn stage1(config: &Config, shared: Arc<Shared>, components: Vec<Component>) -> Result<Self> {
        let report = probe::run_probes();
        let decision = decide_tier(&report, config.disable_fmod_ret);
        tracing::info!(
            tier = ?model::wire_tier(decision),
            fmod_ret_disabled = config.disable_fmod_ret,
            "default protection tier chosen"
        );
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
        // The memory layer (B0-L2M): its threads, the content-hash trust of
        // memory-only images (`by_sha`), and the scanner the monitor supplies.
        let (mem_tx, mem_events) = mpsc::channel();
        let (mem, mem_link) = MemService::start(
            maps.clone(),
            MemServiceConfig {
                content_trust: Some(Arc::new(StoreContentTrust(Arc::clone(&store)))),
                scanner: Some(Arc::clone(&shared) as Arc<dyn MemScanSink>),
                audit: Some(mem_tx),
            },
        )
        .context("start the memory layer")?;
        let service = TaintService::start_with_memory(maps.clone(), placer, Some(ev_tx), Some(ret_tx), Some(mem_link))?;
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
            cgroup: config.cgroup.clone(),
            scope_cgroup: config.scope_cgroup.clone(),
            net: None,
            rule_k: None,
            stop: None,
            stop_reports: None,
            set_plan: None,
            grammar: None,
            shared: Arc::clone(&shared),
            origins: super::sendprompt::Origins::default(),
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
            mem,
            mem_events,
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
            images: ImageWorker::spawn()?,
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
        self_check_system_trust(&self.ctx);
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
        let mut last_tick = Instant::now();
        let kind = loop {
            match cmd.try_recv() {
                Ok(Cmd::Stop(kind)) => break kind,
                Ok(Cmd::MonitorReady) => {
                    self.monitor_ready = true;
                    self.maybe_ready();
                }
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => break StopKind::Deliberate,
            }
            let wait = TICK.saturating_sub(last_tick.elapsed());
            match self.events.recv_timeout(wait) {
                Ok(ev) => {
                    self.handle_event(ev);
                    self.drain_events();
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => match cmd.recv_timeout(wait) {
                    Ok(Cmd::Stop(kind)) => break kind,
                    Ok(Cmd::MonitorReady) => {
                        self.monitor_ready = true;
                        self.maybe_ready();
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break StopKind::Deliberate,
                },
            }
            if last_tick.elapsed() < TICK {
                continue;
            }
            last_tick = Instant::now();
            if let Err(e) = self.step() {
                tracing::error!("default protection failed: {e:#}");
                break StopKind::Failure;
            }
            if self.service.liveness().is_dead() {
                tracing::error!("the B0 taint service ended");
                break StopKind::Failure;
            }
            if self.mem.liveness().iter().any(SourceLiveness::is_dead) {
                tracing::error!("a B0 memory layer thread ended");
                break StopKind::Failure;
            }
        };
        self.registry.stop_all(&mut self.ctx, kind);
        self.mem.stop();
        self.service.stop();
        self.audit.service("stop", json!({ "kind": format!("{kind:?}") }));
        self.shared.publish(model::B0Status::OFF);
    }

    fn step(&mut self) -> Result<()> {
        self.drain_events();
        while let Ok(ev) = self.mem_events.try_recv() {
            self.audit.memory(&ev);
        }
        self.drain_retired();
        self.drain_jobs()?;
        let now = Instant::now();
        self.check_images(now);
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
        let fp = pkgstale::fingerprint(&self.ctx.root, &system_homes());
        if self.pkg_watch.due(fp.clone(), now) {
            self.start_job(Job::Reindex(fp));
        }
    }

    fn handle_event(&mut self, ev: prx_sd_realtime::taint::TaintEvent) {
        let now_ms = prx_sd_trust::now_ms();
        let gov = events::record_gov_written(&self.ctx.store, &self.ctx.table, &ev, now_ms);
        if gov == Some(GovRecord::Recorded) {
            let _ = self.ctx.runtime.maps().remove_trusted(&ev.obj);
        }
        self.audit.event(&ev, gov);
        tell_refusal(&ev, &self.ctx.origins);
        if ev.kind == prx_sd_realtime::taint::EventKind::ListedCommand {
            self.listed_command(&ev);
        }
        self.registry.on_taint_event(&mut self.ctx, &ev);
    }

    fn drain_events(&mut self) {
        while let Ok(ev) = self.events.try_recv() {
            self.handle_event(ev);
        }
    }

    /// A governed process held at a listed command (3.3): read its new argv,
    /// then kill it (A2, A3) or resume it.
    fn listed_command(&mut self, ev: &prx_sd_realtime::taint::TaintEvent) {
        let pid = ev.tgid;
        let Ok(raw) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
            return; // gone
        };
        let argv = super::cmdpat::split_cmdline(&raw);
        let exe = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap_or_default();
        let cwd = std::fs::read_link(format!("/proc/{pid}/cwd")).ok();
        let rule = super::cmdpat::rule(&COMMAND_PATTERNS, &exe, &argv, cwd.as_deref());
        if let Err(e) = self.ctx.runtime.maps().release_command(pid, rule.is_none()) {
            tracing::debug!(pid, "held command not released: {e:#}");
            return;
        }
        let Some(rule) = rule else { return };
        let shown: Vec<&str> = argv.iter().take(8).map(String::as_str).collect();
        tracing::warn!(
            pid,
            tree = ev.tree_id,
            rule = format!("A{rule}"),
            exe = %exe.display(),
            argv = ?shown,
            "a governed program ran a listed command; it was killed"
        );
        self.audit.service(
            "listed_command_refused",
            json!({ "tgid": pid, "tree": ev.tree_id, "rule": rule, "exe": exe.to_string_lossy() }),
        );
        let n = super::notices::Notice::new(super::notices::Kind::Refused, ev.tree_id)
            .rule(&format!("A{rule}"))
            .program(&exe);
        super::notices::post(ev.uid, &n);
    }

    /// Hands every snap image the filesystem table verified since the last
    /// look to the image thread, and logs what it trusted.
    fn check_images(&mut self, now: Instant) {
        while let Ok(done) = self.images.done.try_recv() {
            tracing::info!(
                fs = done.fs,
                mount = %done.mount.display(),
                files = done.walked.files,
                trusted = done.trusted,
                failed = done.failed,
                "snap image from the store: its programs are trusted while it is mounted"
            );
            self.audit.service(
                "snap_image",
                json!({ "fs": done.fs, "mount": done.mount.to_string_lossy(), "trusted": done.trusted, "failed": done.failed }),
            );
        }
        if now.duration_since(self.images.last) < IMAGES_EVERY {
            return;
        }
        self.images.last = now;
        let current = self.ctx.runtime.maps().verified_images();
        self.images.walked.retain(|fs| current.iter().any(|i| i.fs == *fs));
        for image in current {
            if self.images.walked.insert(image.fs) {
                let job = ImageJob {
                    image,
                    maps: self.ctx.runtime.maps().clone(),
                    grammar: self.ctx.grammar.clone(),
                };
                if self.images.jobs.send(job).is_err() {
                    tracing::warn!("the snap image thread ended; new images stay untrusted");
                }
            }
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
                    let fp = pkgstale::fingerprint(&self.ctx.root, &system_homes());
                    if let Err(e) = pkgstale::save(&pkgstale::stamp_path(&self.ctx.data_dir), &fp) {
                        tracing::warn!("package fingerprint not saved: {e:#}");
                    }
                    self.pkg_watch.imported(fp);
                    self.fill_and_activate(u64::from(rec.id))?;
                    // Once: the people of this computer learn that they are
                    // protected from now on.
                    super::notices::post_people(&super::notices::Notice::new(super::notices::Kind::Active, 0));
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
    fn load(&mut self, ctx: &mut B0Context) -> Result<()> {
        let (resolved, plan) = sets::host_plan(&effective_sets(), &ctx.root, &[]);
        // Published first: tier 2 answers from it even when the kernel object
        // that carries the set programs is missing.
        ctx.set_plan = Some(Arc::new(resolved));
        let sp = ctx
            .runtime
            .selfprot()
            .context("the self-protection object, which carries the set programs, is not loaded")?;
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
        // In tier 2 the versioning component's group B answers set accesses
        // and reports those rules itself.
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

// ── Entry points (B0-L2E): interpreter grammars, implicit operands, H-6 ───

/// Loads the interpreter grammars and implicit operands of the effective
/// `interpreters` set (TR-4) and the persistence paths H-6 leaves to A3
/// (MF-8), and gives each trusted interpreter identity its grammar and tool
/// in the kernel word. Without it every interpreter run with a named
/// operand stays pending, and so governed.
///
/// The table is compiled once, at attach: the ids it numbers are in the
/// kernel words of the fill, so a changed local `interpreters` file takes
/// effect at the next service start.
#[derive(Default)]
struct EntryComponent {
    table: Option<prx_sd_trust::interp::GrammarTable>,
}

impl B0Component<B0Context> for EntryComponent {
    fn name(&self) -> &'static str {
        "entry-points"
    }

    fn attach(&mut self, ctx: &mut B0Context) -> Result<()> {
        use prx_sd_realtime::taint_entry::{
            EntryTables, H6_SKIP_CHILDREN, H6_SKIP_SELF, H6_SKIP_SUBTREE, ImplicitSpec,
        };
        use prx_sd_trust::objsets::SkipScope;
        let sets = effective_sets();
        let table = prx_sd_trust::interp::GrammarTable::from_sets(&sets).context("compile the interpreter grammars")?;
        let tables = EntryTables {
            opts: table.kernel_opts(),
            grammars: table.kernel_grammars(),
            names: table.kernel_names(),
            implicit: table
                .kernel_implicit()
                .iter()
                .map(|r| ImplicitSpec {
                    tool: r.tool,
                    flags: r.flags,
                    names: r
                        .names
                        .iter()
                        .take(usize::try_from(r.count).unwrap_or(0))
                        .copied()
                        .collect(),
                })
                .collect(),
            subs: table.kernel_implicit_subs(),
        };
        let maps = ctx.runtime.maps();
        maps.load_entry_tables(&tables)
            .context("load the interpreter grammars")?;
        let skip: Vec<(PathBuf, u32)> = sets
            .h6_skip_paths()
            .into_iter()
            .map(|(path, scope)| {
                let bits = match scope {
                    SkipScope::Object => H6_SKIP_SELF,
                    SkipScope::Children => H6_SKIP_CHILDREN,
                    SkipScope::Subtree => H6_SKIP_SUBTREE,
                };
                (ctx.root.join(path.strip_prefix("/").unwrap_or(&path)), bits)
            })
            .collect();
        match maps.load_h6_skip(&skip) {
            Ok(written) => tracing::info!(
                grammars = tables.grammars.len(),
                implicit = tables.implicit.len(),
                h6_skip = written.len(),
                "interpreter grammars loaded into the kernel"
            ),
            Err(e) => tracing::warn!("H-6 skip paths not loaded (persistence files there count as code files): {e:#}"),
        }
        ctx.grammar = Some(Arc::new(table.clone()));
        self.table = Some(table);
        Ok(())
    }

    fn kernel_word(&self, path: &Path, bits: u16) -> Option<u32> {
        self.table.as_ref().map(|t| t.kernel_word(path, bits))
    }

    fn report(&self) -> ComponentReport {
        ComponentReport::default()
    }
}

/// The content-hash trust of memory-only images: `by_sha` of the trust index.
struct StoreContentTrust(Arc<TrustStore>);

impl ContentTrust for StoreContentTrust {
    fn trusted_sha256(&self, sha256: &[u8; 32]) -> bool {
        match self.0.by_sha(prx_sd_trust::Sha256(*sha256)) {
            Ok(rec) => rec.is_some_and(|r| r.class.is_trusted()),
            Err(e) => {
                tracing::warn!("by_sha lookup failed (image left untrusted): {e}");
                false
            }
        }
    }
}

// ── Tree stop (B0-L4) and rule K's B0 side (B0-L10) ────────────────────────

/// Loads the tree-stop refusals (tier 1), runs the stop worker, and gives
/// rule K its B0 side: identities and governed trees from the taint maps, and
/// the tree stop.
#[derive(Default)]
struct StopComponent {
    runtime: Option<prx_sd_realtime::ebpf::stop::StopRuntime>,
    worker: Option<prx_sd_realtime::stop::StopWorker>,
}

impl B0Component<B0Context> for StopComponent {
    fn name(&self) -> &'static str {
        "tree-stop"
    }

    fn attach(&mut self, ctx: &mut B0Context) -> Result<()> {
        use prx_sd_realtime::ebpf::stop::{StopOptions, StopRuntime, spawn_stop_worker, stop_config};
        let opts = StopOptions::from_decision(&ctx.decision);
        let refusals = match StopRuntime::start(&ctx.runtime, &opts) {
            Ok(rt) => {
                let r = rt.kernel_refusals();
                self.runtime = Some(rt);
                r
            }
            Err(e) => {
                tracing::warn!("tree-stop refusals not loaded (a stopped tree is killed without them): {e:#}");
                prx_sd_realtime::stop::KernelRefusals::Absent
            }
        };
        let (reports_tx, reports_rx) = mpsc::channel();
        // The script an interpreter member runs is captured with the
        // executables, so a stopped script can be quarantined (rule M).
        let scripts = ctx.grammar.clone().map(|g| -> prx_sd_realtime::stop::ScriptOf {
            Arc::new(move |tgid| super::sendprompt::operand_file(&g, tgid))
        });
        let (worker, handle) = spawn_stop_worker(
            ctx.runtime.maps().clone(),
            refusals,
            ctx.cgroup.clone(),
            stop_config(&ctx.decision),
            scripts,
            move |r: prx_sd_realtime::stop::StopReport<std::os::fd::OwnedFd>| {
                log_stop(&r);
                let _ = reports_tx.send(r);
            },
        )
        .context("start the stop worker")?;
        self.worker = Some(worker);
        ctx.stop = Some(handle.clone());
        ctx.stop_reports = Some(reports_rx);
        ctx.rule_k = Some(prx_sd_realtime::rule_k::B0RuleK {
            lookup: Arc::new(prx_sd_realtime::ebpf::rule_k::TaintLookup::new(
                ctx.runtime.maps().clone(),
            )),
            stopper: Arc::new(handle),
        });
        Ok(())
    }

    fn report(&self) -> ComponentReport {
        ComponentReport::default()
    }

    fn stop(&mut self, _ctx: &mut B0Context, _kind: StopKind) {
        // The worker finishes the stops it has started; the refusals stay
        // pinned with the rest of the kernel state.
        drop(self.worker.take());
        drop(self.runtime.take());
    }
}

/// The command patterns in force for listed commands held at exec (3.3).
static COMMAND_PATTERNS: std::sync::LazyLock<Vec<prx_sd_trust::objsets::CommandPattern>> =
    std::sync::LazyLock::new(|| crate::commands::trust::effective_sets().command_patterns().to_vec());

/// A tier 1 refusal in the critical ring, told to the process's user.
///
/// The program named (and offered for trust) is what the tree started
/// from: its untrusted program, or the script a trusted interpreter runs;
/// none when no one grant would change it (a network pipe). Before the P1
/// thread has looked at the tree, the refusing process's own program.
fn tell_refusal(ev: &prx_sd_realtime::taint::TaintEvent, origins: &super::sendprompt::Origins) {
    use prx_sd_realtime::selfprot::{EV_SET_REFUSED, EV_SP_REFUSED, SelfRefusal, SetRefusal};
    use prx_sd_realtime::taint::EventKind;
    let EventKind::Unknown(kind) = ev.kind else { return };
    let rule = match kind {
        EV_SET_REFUSED => format!("A{}", SetRefusal::from_aux(ev.aux).rule),
        EV_SP_REFUSED => match SelfRefusal::from_u32(ev.aux) {
            SelfRefusal::KernelControl
            | SelfRefusal::KernelCode
            | SelfRefusal::Bpf
            | SelfRefusal::Mount
            | SelfRefusal::MountMove
            | SelfRefusal::Remount => "A5".to_owned(),
            SelfRefusal::Socket => "SVC".to_owned(),
            // Inside the mirror lag the unlink is retried by the program.
            SelfRefusal::MirrorLag => return,
            _ => "A6".to_owned(),
        },
        _ => return,
    };
    let n = super::notices::Notice::new(super::notices::Kind::Refused, ev.tree_id).rule(&rule);
    let n = match refusal_program(origins, ev.tree_id, ev.tgid) {
        Some(p) => n.program(&p),
        None => n.piped(matches!(
            origins.lock().get(&ev.tree_id),
            Some(super::sendprompt::TreeOrigin::Piped)
        )),
    };
    super::notices::post(ev.uid, &n);
}

/// The program a refusal in tree `tree` names: the tree's origin when the
/// P1 thread recorded one, else the refusing process's own program.
fn refusal_program(origins: &super::sendprompt::Origins, tree: u64, tgid: u32) -> Option<PathBuf> {
    use super::sendprompt::TreeOrigin;
    let origin = origins.lock().get(&tree).cloned();
    match origin {
        Some(TreeOrigin::Program(p) | TreeOrigin::Script(p)) => Some(p),
        Some(TreeOrigin::Piped | TreeOrigin::Other) => None,
        None => std::fs::read_link(format!("/proc/{tgid}/exe")).ok(),
    }
}

/// One finished tree stop: logged, and told to the tree's users.
fn log_stop(r: &prx_sd_realtime::stop::StopReport<std::os::fd::OwnedFd>) {
    tracing::warn!(
        tree_id = r.tree_id,
        cause = r.cause.as_str(),
        phase = ?r.phase,
        members = r.members.len(),
        killed = r.killed,
        error = ?r.error,
        "governed tree stopped"
    );
    let n = super::notices::Notice::new(super::notices::Kind::Stopped, r.tree_id).rule(r.cause.as_str());
    let n = match super::versioning::stop_program(r) {
        Some(p) => n.program(&p),
        None => n,
    };
    for uid in super::versioning::stop_uids(r) {
        super::notices::post(uid, &n);
    }
}

// ── Network layer (B0-L7N) ─────────────────────────────────────────────────

/// Resolver Unix sockets a governed process may use for names (D-3).
const RESOLVER_SOCKETS: [&str; 2] = ["/run/systemd/resolve/io.systemd.Resolve", "/run/nscd/socket"];

/// The network layer: the kernel programs (P1 document-then-send, IOC
/// addresses, refused socket families), the service thread that reads
/// their ring, and the governed DNS proxy that governed port-53 traffic is
/// redirected to.
///
/// P1 refusals are told to the tree's user as notices and answered by root
/// (`sd trust allow --send`, [`super::sendprompt`]) until the agent channel
/// exists.
#[derive(Default)]
struct NetComponent {
    service: Option<prx_sd_realtime::ebpf::NetService>,
    proxy: Option<Arc<prx_sd_realtime::dns_proxy::governed::GovernedDnsProxy>>,
    trees: Option<mpsc::Sender<TaintEvent>>,
    /// Tree starts and ends for the P1 thread.
    p1_trees: Option<mpsc::Sender<super::sendprompt::P1In>>,
    degraded: u32,
}

/// The proxy's sockets: those systemd passed, else bound here.
fn proxy_sockets() -> Vec<prx_sd_realtime::dns_proxy::governed::ActivatedSocket> {
    use prx_sd_realtime::dns_proxy::governed::{ActivatedSocket, activated_sockets};
    use prx_sd_realtime::net::abi::{PROXY_ADDR, PROXY_PORT};
    match activated_sockets() {
        Ok(s) if !s.is_empty() => return s,
        Ok(_) => {}
        Err(e) => tracing::warn!("socket activation: {e:#}"),
    }
    let mut out = Vec::new();
    match std::net::UdpSocket::bind((PROXY_ADDR, PROXY_PORT)) {
        Ok(s) => out.push(ActivatedSocket::Udp(s)),
        Err(e) => tracing::warn!("governed DNS proxy (UDP) not bound: {e}"),
    }
    match std::net::TcpListener::bind((PROXY_ADDR, PROXY_PORT)) {
        Ok(s) => out.push(ActivatedSocket::Tcp(s)),
        Err(e) => tracing::warn!("governed DNS proxy (TCP) not bound: {e}"),
    }
    // Both or none: a redirect to a half-bound proxy breaks the other half.
    if out.len() < 2 {
        out.clear();
    }
    out
}

impl B0Component<B0Context> for NetComponent {
    fn name(&self) -> &'static str {
        "network"
    }

    fn attach(&mut self, ctx: &mut B0Context) -> Result<()> {
        use prx_sd_realtime::dns_proxy::DnsFilters;
        use prx_sd_realtime::dns_proxy::governed::ActivatedSocket;
        use prx_sd_realtime::dns_proxy::governed::{GovernedDnsProxy, ProxyOptions};
        use prx_sd_realtime::ebpf::{KernelClients, NetOptions, NetRuntime, NetService};
        use prx_sd_realtime::net::tunnel::TunnelGuard;
        use std::os::fd::AsFd as _;

        let sockets = proxy_sockets();
        let d = ctx.decision;
        let mut opts = NetOptions::new(ctx.runtime.pin_dir().to_path_buf(), d.tier, d.refusal, d.btrfs_key);
        if let Some(scope) = &ctx.scope_cgroup {
            opts.cgroup_root.clone_from(scope);
            opts.scope_cgroup = Some(scope.clone());
        }
        opts.dns_redirect = !sockets.is_empty();
        let runtime = NetRuntime::start(&opts).context("load the network programs")?;
        let maps = runtime.maps().clone();
        for s in &sockets {
            let fd = match s {
                ActivatedSocket::Udp(u) => u.as_fd(),
                ActivatedSocket::Tcp(t) => t.as_fd(),
            };
            if let Err(e) = maps.mark_proxy_socket(fd) {
                tracing::warn!("governed DNS proxy socket not marked: {e:#}");
            }
        }
        let resolvers: Vec<PathBuf> = RESOLVER_SOCKETS.iter().map(|p| ctx.root.join(&p[1..])).collect();
        if let Err(e) = maps.set_resolver_sockets(&resolvers) {
            tracing::warn!("resolver sockets not loaded: {e:#}");
        }
        let ips = ctx.data_dir.join("ioc").join("ip-blocklist.txt");
        if ips.is_file() {
            match prx_sd_realtime::ioc_filter::IocFilter::load_ip_blocklist(&ips).map(|f| maps.set_iocs_from(&f)) {
                Ok(Ok(n)) => tracing::info!(count = n, "IOC addresses loaded for governed trees"),
                Ok(Err(e)) | Err(e) => tracing::warn!("IOC addresses not loaded: {e:#}"),
            }
        }
        let (p1_tx, p1_rx) = mpsc::channel();
        let (p1_in_tx, p1_in_rx) = mpsc::channel();
        let (store, table, flags, net, grammar, origins) = (
            Arc::clone(&ctx.store),
            Arc::clone(&ctx.table),
            ctx.runtime.maps().clone(),
            maps.clone(),
            ctx.grammar.clone(),
            Arc::clone(&ctx.origins),
        );
        std::thread::Builder::new()
            .name("b0-p1".into())
            .spawn(move || {
                super::sendprompt::run(&p1_in_rx, &store, &table, flags, &net, grammar.as_deref(), origins);
            })
            .context("spawn the P1 thread")?;
        let forward_tx = p1_in_tx.clone();
        std::thread::Builder::new()
            .name("b0-p1-fwd".into())
            .spawn(move || super::sendprompt::forward(&p1_rx, &forward_tx))
            .context("spawn the P1 forwarder")?;
        let (trees_tx, trees_rx) = mpsc::channel();
        let service = NetService::start(maps.clone(), p1_tx.clone(), Some(trees_rx), None)
            .context("start the network service")?;
        let mut proxy_up = false;
        if !sockets.is_empty() {
            let data_dir = ctx.data_dir.clone();
            let clients = Arc::new(KernelClients {
                net: maps,
                taint: ctx.runtime.maps().clone(),
            });
            let started = GovernedDnsProxy::start(
                move || DnsFilters::load(&data_dir),
                clients,
                TunnelGuard::new(),
                p1_tx,
                ProxyOptions::default(),
            )
            .and_then(|p| p.serve(sockets).map(|_| p));
            match started {
                Ok(p) => {
                    proxy_up = true;
                    self.proxy = Some(p);
                }
                Err(e) => tracing::warn!("governed DNS proxy not started: {e:#}"),
            }
        }
        let status = runtime.status();
        self.degraded = status.degraded_rows();
        if !proxy_up {
            self.degraded |= prx_sd_realtime::net::policy::D_DNS;
        }
        if !status.missing.is_empty() {
            tracing::warn!(missing = ?status.missing, "network programs not attached");
        }
        ctx.net = Some(runtime);
        self.service = Some(service);
        self.trees = Some(trees_tx);
        self.p1_trees = Some(p1_in_tx);
        Ok(())
    }

    fn on_taint_event(&mut self, _ctx: &mut B0Context, event: &TaintEvent) {
        if event.kind == taint::EventKind::TreeNew
            && let Some(tx) = &self.trees
        {
            let _ = tx.send(*event);
        }
        if matches!(event.kind, taint::EventKind::TreeNew | taint::EventKind::TreeEnd)
            && let Some(tx) = &self.p1_trees
        {
            let _ = tx.send(super::sendprompt::P1In::Tree(*event));
        }
    }

    fn report(&self) -> ComponentReport {
        let failed = self.service.as_ref().is_some_and(|s| s.liveness().is_dead());
        ComponentReport {
            enforcing: Vec::new(),
            degraded: self.degraded,
            failed,
        }
    }

    fn stop(&mut self, ctx: &mut B0Context, _kind: StopKind) {
        if let Some(p) = self.proxy.take() {
            p.stop();
        }
        if let Some(mut s) = self.service.take() {
            s.stop();
        }
        self.trees = None;
        self.p1_trees = None;
        // The programs and maps stay pinned (design 1.11).
        drop(ctx.net.take());
    }
}

// ── Origin capture (B0-L6) ─────────────────────────────────────────────────

/// How long a first exec waits before its origin is read, so the creation
/// record of the same file, which comes on another ring, is in the journal.
const ORIGIN_EXEC_SETTLE: Duration = Duration::from_millis(250);
/// First execs queued for the lookup thread; more are dropped.
const ORIGIN_EXEC_QUEUE: usize = 1024;
/// Identities whose first exec was recorded, kept to skip repeats.
const ORIGIN_SEEN_MAX: usize = 65_536;
/// The creation journal is pruned this often.
const ORIGIN_PRUNE_EVERY: Duration = Duration::from_secs(3600);

/// Feeds the creation journal from the kernel's origin ring (creations by
/// processes worth recording, changes of `user.xdg.origin.url`) and records
/// the origin of an untrusted executable at the first exec that starts a
/// tree (design 3.9). Origin never grants trust: the component enforces
/// nothing, and capture off (a kernel without the programs) only leaves
/// downloads unlabelled.
#[derive(Default)]
struct OriginComponent {
    reader: Option<prx_sd_realtime::origin_capture::OriginReader>,
    exec_tx: Option<mpsc::SyncSender<(u32, Instant)>>,
    dropped: u64,
}

impl B0Component<B0Context> for OriginComponent {
    fn name(&self) -> &'static str {
        "origin-capture"
    }

    fn attach(&mut self, ctx: &mut B0Context) -> Result<()> {
        let (tx, rx) = mpsc::channel();
        let Some(reader) = ctx.runtime.origin_reader(tx)? else {
            tracing::warn!("origin capture is off: this kernel refused its programs");
            return Ok(());
        };
        self.reader = Some(reader);
        let store = Arc::clone(&ctx.store);
        let table = Arc::clone(&ctx.table);
        std::thread::Builder::new()
            .name("b0-origin-journal".into())
            .spawn(move || journal_loop(&store, &table, &rx))
            .context("spawn the origin journal")?;
        let (exec_tx, exec_rx) = mpsc::sync_channel(ORIGIN_EXEC_QUEUE);
        let store = Arc::clone(&ctx.store);
        let table = Arc::clone(&ctx.table);
        let maps = ctx.runtime.maps().clone();
        // Its own thread: opening an executable may wait on a FUSE daemon.
        std::thread::Builder::new()
            .name("b0-origin-exec".into())
            .spawn(move || exec_loop(&store, &table, &maps, &exec_rx))
            .context("spawn the first-exec recorder")?;
        self.exec_tx = Some(exec_tx);
        Ok(())
    }

    fn on_taint_event(&mut self, _ctx: &mut B0Context, event: &TaintEvent) {
        if event.kind != taint::EventKind::TreeNew {
            return;
        }
        if let Some(tx) = &self.exec_tx
            && tx.try_send((event.tgid, Instant::now())).is_err()
        {
            self.dropped += 1;
            if self.dropped.is_power_of_two() {
                tracing::warn!(dropped = self.dropped, "first execs not recorded: the queue is full");
            }
        }
    }

    fn report(&self) -> ComponentReport {
        ComponentReport::default()
    }

    fn stop(&mut self, _ctx: &mut B0Context, _kind: StopKind) {
        // The journal thread ends when the reader's sender drops; the exec
        // thread when its sender drops (it is not joined: it may wait on a
        // FUSE daemon).
        self.exec_tx = None;
        if let Some(mut r) = self.reader.take() {
            let (full, no_key) = r.counters();
            if full > 0 || no_key > 0 {
                tracing::info!(ring_full = full, no_key, "origin capture counters");
            }
            r.stop();
        }
    }
}

/// The trust crate's actor of a kernel record.
fn origin_actor(table: &FsTable, a: &prx_sd_realtime::origin_capture::OriginActor) -> prx_sd_trust::origin::Actor {
    let exe = a.exe.and_then(|(k, ctime_ns, size)| {
        table
            .stored_key(kernel_form(k))
            .map(|obj| IdentityKey { obj, ctime_ns, size })
    });
    prx_sd_trust::origin::Actor {
        exe,
        id_word: a.id_word,
        governed: a.flags & taint::PT_GOVERNED_MASK != 0,
        netpipe: a.flags & taint::PT_NETPIPE != 0,
        tree_id: a.tree_id,
        tgid: a.tgid,
        start_boottime: a.start_boottime,
    }
}

/// Applies one origin record to the journal.
fn apply_origin(
    journal: prx_sd_trust::origin::OriginJournal<'_>,
    table: &FsTable,
    ev: &prx_sd_realtime::origin_capture::OriginEvent,
    now_ms: i64,
) -> Result<()> {
    use prx_sd_realtime::origin_capture::OriginKind;
    let Some(obj) = table.stored_key(kernel_form(ev.obj)) else {
        return Ok(());
    };
    let actor = origin_actor(table, &ev.actor);
    match ev.kind {
        OriginKind::Created => {
            journal.on_created(obj, actor, now_ms)?;
        }
        OriginKind::XattrSet => {
            journal.on_origin_xattr(obj, actor, Some(ev.value.clone()), now_ms)?;
        }
        OriginKind::XattrRemoved => {
            journal.on_origin_xattr(obj, actor, None, now_ms)?;
        }
    }
    Ok(())
}

fn journal_loop(
    store: &TrustStore,
    table: &FsTable,
    rx: &mpsc::Receiver<prx_sd_realtime::origin_capture::OriginEvent>,
) {
    let journal = prx_sd_trust::origin::OriginJournal::new(store);
    let mut pruned = Instant::now();
    let mut failed = 0u64;
    loop {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(ev) => {
                if let Err(e) = apply_origin(journal, table, &ev, prx_sd_trust::now_ms()) {
                    failed += 1;
                    if failed.is_power_of_two() {
                        tracing::warn!(failed, "origin record not journalled: {e:#}");
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        }
        if pruned.elapsed() >= ORIGIN_PRUNE_EVERY {
            pruned = Instant::now();
            match journal.prune(prx_sd_trust::now_ms()) {
                Ok(n) if n > 0 => tracing::debug!(pruned = n, "creation journal pruned"),
                Ok(_) => {}
                Err(e) => tracing::warn!("creation journal not pruned: {e:#}"),
            }
        }
    }
}

fn exec_loop(store: &TrustStore, table: &FsTable, maps: &TaintMaps, rx: &mpsc::Receiver<(u32, Instant)>) {
    let mut seen: HashSet<IdentityKey> = HashSet::new();
    for (tgid, at) in rx {
        if let Err(e) = first_exec(store, table, maps, &mut seen, tgid, at) {
            tracing::debug!(tgid, "first exec origin not recorded: {e:#}");
        }
    }
}

/// Records the origin of the executable of `tgid`, which just started a tree.
fn first_exec(
    store: &TrustStore,
    table: &FsTable,
    maps: &TaintMaps,
    seen: &mut HashSet<IdentityKey>,
    tgid: u32,
    at: Instant,
) -> Result<()> {
    let link = PathBuf::from(format!("/proc/{tgid}/exe"));
    let path = std::fs::read_link(&link).context("readlink exe")?;
    let file = File::open(&link).context("open exe")?;
    let md = file.metadata().context("fstat exe")?;
    let Some(k) = maps.object_key(&file)? else {
        return Ok(());
    };
    let Some(obj) = table.stored_key(kernel_form(k)) else {
        return Ok(());
    };
    let id = IdentityKey {
        obj,
        ctime_ns: md.ctime().saturating_mul(1_000_000_000).saturating_add(md.ctime_nsec()),
        size: md.size(),
    };
    if seen.contains(&id) {
        return Ok(());
    }
    if let Some(wait) = ORIGIN_EXEC_SETTLE.checked_sub(at.elapsed()) {
        std::thread::sleep(wait);
    }
    let net_derived = maps.obj_mark(&k)? & prx_sd_realtime::taint_entry::OM_NET_DERIVED != 0;
    let media = media_of(&path, md.dev());
    let journal = prx_sd_trust::origin::OriginJournal::new(store);
    let origin = journal.origin_of(obj, net_derived, &media)?;
    let recorded = journal.record_first_exec(id, &path, origin, prx_sd_trust::now_ms())?;
    tracing::debug!(tgid, path = %path.display(), origin = ?recorded, "first exec origin");
    if seen.len() >= ORIGIN_SEEN_MAX {
        seen.clear();
    }
    seen.insert(id);
    Ok(())
}

/// The kernel encoding (`MKDEV`) of a userspace `st_dev`.
const fn kdev_of(dev: u64) -> u32 {
    let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
    let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
    #[expect(clippy::cast_possible_truncation, reason = "MKDEV keeps 12 major and 20 minor bits")]
    let k = ((major << 20) | (minor & 0xf_ffff)) as u32;
    k
}

/// The media class of the mount holding `path` (design 3.9): the mount of
/// its device, or the longest mount point above it, removable when its
/// block device or that device's disk says so or when udisks2 mounted it.
fn media_of(path: &Path, dev: u64) -> prx_sd_trust::origin::Media {
    let mounts: Vec<taint::MountRec> = std::fs::read_to_string("/proc/self/mountinfo").map_or_else(
        |_| Vec::new(),
        |t| t.lines().filter_map(taint::parse_mountinfo_line).collect(),
    );
    let kdev = kdev_of(dev);
    let by_dev = mounts.iter().find(|m| m.kdev == kdev);
    let mount = by_dev.or_else(|| {
        mounts
            .iter()
            .filter(|m| path.starts_with(unescape(&m.mount_point)))
            .max_by_key(|m| m.mount_point.len())
    });
    let mount_point = mount.map_or_else(String::new, |m| unescape(&m.mount_point).to_string_lossy().into_owned());
    let (major, minor) = (kdev >> 20, kdev & 0xf_ffff);
    let sys = PathBuf::from(format!("/sys/dev/block/{major}:{minor}"));
    let flag = |p: PathBuf| std::fs::read_to_string(p).is_ok_and(|s| s.trim() == "1");
    let removable = flag(sys.join("removable")) || flag(sys.join("..").join("removable"));
    let uuid = mount.and_then(|m| fs_uuid(&m.source));
    prx_sd_trust::origin::Media::of_mount(&mount_point, removable, uuid)
}

/// The 16-byte filesystem UUID of a block device, from `/dev/disk/by-uuid`.
fn fs_uuid(source: &str) -> Option<[u8; 16]> {
    let dev = std::fs::canonicalize(source).ok()?;
    let rd = std::fs::read_dir("/dev/disk/by-uuid").ok()?;
    let name = rd
        .flatten()
        .find(|e| std::fs::canonicalize(e.path()).is_ok_and(|p| p == dev))?
        .file_name();
    parse_uuid(name.to_str()?)
}

/// `8-4-4-4-12` hex to bytes; `None` for any other form (FAT serials).
fn parse_uuid(s: &str) -> Option<[u8; 16]> {
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 || s.len() != 36 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

// ── Refused programs ───────────────────────────────────────────────────────

/// States D-PROG while the generation runs without programs the kernel
/// refused to load (the load leaves a refused memory-layer program out
/// rather than turning default protection off).
#[derive(Default)]
struct ProgramsComponent {
    rows: u32,
}

impl B0Component<B0Context> for ProgramsComponent {
    fn name(&self) -> &'static str {
        "programs"
    }

    fn attach(&mut self, ctx: &mut B0Context) -> Result<()> {
        let refused = ctx.runtime.refused_programs();
        if !refused.is_empty() {
            tracing::error!(
                ?refused,
                "default protection runs without programs the kernel refused (D-PROG)"
            );
            self.rows = prx_sd_sdk::DegradedRow::ProgramsRefused.mask();
        }
        Ok(())
    }

    fn report(&self) -> ComponentReport {
        ComponentReport {
            enforcing: Vec::new(),
            degraded: self.rows,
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

    /// A refusal names what its tree started from: the untrusted program,
    /// or the script a trusted interpreter runs; nothing for a network pipe;
    /// the refusing process's own program before the tree was looked at.
    #[test]
    fn refusals_name_the_tree_origin() {
        use super::super::sendprompt::{Origins, TreeOrigin};
        let origins = Origins::default();
        origins
            .lock()
            .insert(1, TreeOrigin::Program(PathBuf::from("/home/a/Downloads/tool")));
        origins
            .lock()
            .insert(2, TreeOrigin::Script(PathBuf::from("/home/a/Downloads/x.py")));
        origins.lock().insert(3, TreeOrigin::Piped);
        assert_eq!(
            refusal_program(&origins, 1, 1),
            Some(PathBuf::from("/home/a/Downloads/tool"))
        );
        assert_eq!(
            refusal_program(&origins, 2, 1),
            Some(PathBuf::from("/home/a/Downloads/x.py"))
        );
        assert_eq!(refusal_program(&origins, 3, std::process::id()), None);
        assert_eq!(
            refusal_program(&origins, 4, std::process::id()),
            std::fs::read_link("/proc/self/exe").ok()
        );
    }

    #[test]
    fn device_numbers_and_uuids_decode() {
        // makedev(8, 17) and makedev(259, 3) in the glibc encoding.
        assert_eq!(kdev_of(0x811), (8 << 20) | 0x11);
        assert_eq!(kdev_of((259 << 8) | 3), (259 << 20) | 3);
        let big_minor = (0x12u64 << 8) | 0x45 | (0x123u64 << 12) << 8;
        assert_eq!(kdev_of(big_minor) >> 20, 0x12);
        assert_eq!(
            parse_uuid("0fd2e7a1-3b4c-4d5e-8f90-112233445566"),
            Some([
                0x0f, 0xd2, 0xe7, 0xa1, 0x3b, 0x4c, 0x4d, 0x5e, 0x8f, 0x90, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66
            ])
        );
        assert_eq!(parse_uuid("1234-ABCD"), None, "a FAT serial is no UUID");
        assert_eq!(parse_uuid("0fd2e7a13b4c4d5e8f90112233445566xxxx"), None);
    }

    #[test]
    fn mount_points_are_unescaped() {
        assert_eq!(unescape("/mnt/my\\040disk"), PathBuf::from("/mnt/my disk"));
        assert_eq!(unescape("/a\\134b"), PathBuf::from("/a\\b"));
        assert_eq!(unescape("/plain"), PathBuf::from("/plain"));
        assert_eq!(unescape("/end\\04"), PathBuf::from("/end\\04"));
    }
}
