//! The scan run (design 9.2): manifest, batches, decryption or expansion,
//! classification, `sd` per split, `clamscan` in `all`, and the outputs.
//!
//! Results are held in memory and in `/out` (tmpfs) and written to the run
//! volume (`/results`) once, at the end, after they validate (F8).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, bail};
use detection_bench_schema::canonical::{sha256_hex, write_document, write_line};
use detection_bench_schema::enums::{Arch, CorpusKind, FileType, Level, ObjectStatus, Purpose};
use detection_bench_schema::forms::{Commit, Date, Digest, Id, Label, Lineage, Name, Timestamp};
use detection_bench_schema::manifest::{Delivery, ManifestRecord, parse_manifest, seal};
use detection_bench_schema::resolved::{ResolvedRecord, SCHEMA as RESOLVED_SCHEMA};
use detection_bench_schema::results::{
    ClamavIdentity, ClamavVerdict, CleanTotals, CorpusIdentity, Counters, Identity, ObjectRecord, ResultsFile, RunInfo,
    SCHEMA as RESULTS_SCHEMA, SignaturesIdentity, SplitVerdict, Verdicts, VmIdentity,
};
use detection_bench_schema::sources::SourcesFile;
use detection_bench_tool::runlog::RunLog;
use detection_bench_tool::{baseline, report, waivers};

use crate::clamscan::{self, ClamVerdict};
use crate::classify::{self, Classifier};
use crate::decrypt::{self, ml_engine_allowed};
use crate::expand::{Expander, Limits};
use crate::hashstore::HashStore;
use crate::lineage;
use crate::sd::{Kept, Scanner, SdRunner, scan_batch, time_limit};
use crate::splits::{self, MlClass, SD_HAS_ML_SWITCH, SplitPlan};

/// The file-type table, compiled in so its hash is part of the binary.
pub const TYPES_TOML: &str = include_str!("../../corpus/types.toml");

pub const BATCH_OBJECTS: usize = 500;
pub const BATCH_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Everything a run needs; paths are the container paths of design 9.1.
#[derive(Debug, Clone)]
pub struct RunArgs {
    pub purpose: Purpose,
    pub run_id: Name,
    pub snapshot: Label,
    pub manifest_sha256: Id,
    /// `/corpus` (malicious) or `/clean`.
    pub corpus: PathBuf,
    pub meta: PathBuf,
    pub sd: PathBuf,
    pub sd_commit: Commit,
    /// `/sigs/prxsd/<commit>`.
    pub sigs: PathBuf,
    /// `/sigs/prxsd-builtin/<sd-commit>`.
    pub builtin: PathBuf,
    pub retro: Option<(PathBuf, Date)>,
    pub splits: Vec<String>,
    /// `/sigs/clamav/<date>`.
    pub clamav: PathBuf,
    pub clamscan: PathBuf,
    pub work: PathBuf,
    pub data: PathBuf,
    pub out: PathBuf,
    pub final_dir: PathBuf,
    pub threads: u32,
    pub images: BTreeMap<Label, Digest>,
    pub vm_name: Label,
    pub waivers: Option<PathBuf>,
}

/// The run's printed summary (counts only).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RunSummary {
    pub objects: u64,
    pub batches: u64,
    pub files: u64,
}

fn now() -> Timestamp {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
    Timestamp::from_unix(secs)
}

fn read_file(path: &Path, cap: u64) -> Result<Vec<u8>> {
    let f = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut buf = Vec::new();
    f.take(cap + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > cap {
        bail!("{} too large", path.display());
    }
    Ok(buf)
}

fn file_sha256(path: &Path) -> Result<Id> {
    use sha2::Digest as _;
    let mut f = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(buf.get(..n).unwrap_or_default());
    }
    Ok(Id::new(detection_bench_schema::canonical::hex_lower(&h.finalize()))?)
}

/// Loads a sealed snapshot manifest and checks it against the expected hash.
pub fn load_manifest(meta: &Path, snapshot: &Label, expected: &Id) -> Result<Vec<ManifestRecord>> {
    let dir = meta.join("snapshots").join(snapshot.as_str());
    let m = read_file(&dir.join("manifest.jsonl"), 1 << 30)?;
    let s = String::from_utf8(read_file(&dir.join("SEALED"), 1024)?)?;
    if seal(&m) != s {
        bail!("snapshot is not sealed or its seal does not match");
    }
    if sha256_hex(&m) != expected.as_str() {
        bail!("manifest hash differs from --manifest-sha256");
    }
    Ok(parse_manifest(&m)?)
}

/// The alias table `bench/corpus/aliases.toml`, imported to
/// `/meta/inbox/aliases.toml`: `[aliases]` with `"<signature>" = "<family>"`.
pub fn load_aliases(bytes: &[u8]) -> Result<BTreeMap<String, Label>> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Raw {
        #[serde(default)]
        aliases: BTreeMap<String, String>,
    }
    let raw: Raw = toml::from_str(std::str::from_utf8(bytes)?)?;
    raw.aliases
        .into_iter()
        .map(|(k, v)| {
            Ok((
                k.to_ascii_lowercase(),
                Label::new(v).map_err(|e| anyhow!("alias family: {e}"))?,
            ))
        })
        .collect()
}

/// The family of a record (design 8.1).
pub fn family(record: &ManifestRecord, aliases: &BTreeMap<String, Label>) -> Label {
    let base = Label::family_from_signature(record.source_signature.as_ref().map(Name::as_str));
    aliases.get(base.as_str()).cloned().unwrap_or(base)
}

fn clamav_db_version(dir: &Path) -> Result<Name> {
    for name in ["daily.cld", "daily.cvd"] {
        let p = dir.join(name);
        if let Ok(f) = File::open(&p) {
            let mut head = [0u8; 512];
            let mut r = f.take(512);
            r.read_exact(&mut head)?;
            let text = String::from_utf8_lossy(&head);
            let v = text.split(':').nth(2).map_or("", str::trim);
            if text.starts_with("ClamAV-VDB:") && !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) {
                return Ok(Name::new(v)?);
            }
            bail!("daily database header");
        }
    }
    bail!("no daily ClamAV database")
}

fn clamav_engine(clamscan: &Path) -> Result<Name> {
    let mut cmd = std::process::Command::new(clamscan);
    cmd.arg("--version").env_clear();
    let c = crate::proc::run_captured(cmd, std::time::Duration::from_secs(60))?;
    // "ClamAV 1.4.3/27000/..." or "ClamAV 1.4.3"
    let text = String::from_utf8_lossy(&c.stdout);
    let v = text
        .strip_prefix("ClamAV ")
        .and_then(|r| r.split(['/', '\n', ' ']).next())
        .unwrap_or("unknown");
    Ok(Name::from_source(v))
}

fn digest_tree(dir: &Path) -> Result<Id> {
    let mut listing = String::new();
    for f in splits::files_below(dir)? {
        let rel = f.strip_prefix(dir).unwrap_or(&f).to_string_lossy().into_owned();
        let _ = writeln!(listing, "{}  {rel}", file_sha256(&f)?);
    }
    Ok(Id::new(sha256_hex(listing.as_bytes()))?)
}

fn commit_of(path: &Path) -> Result<Commit> {
    let name = path.file_name().and_then(|n| n.to_str()).context("signature path")?;
    Ok(Commit::new(name)?)
}

fn vm_identity(name: &Label) -> VmIdentity {
    let cpus = std::thread::available_parallelism().map_or(1, |n| u32::try_from(n.get()).unwrap_or(u32::MAX));
    let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let kb: u64 = meminfo
        .lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))
        .and_then(|r| r.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_else(|_| "unknown".into());
    VmIdentity {
        name: name.clone(),
        cpus,
        memory_bytes: kb * 1024,
        kernel: Name::from_source(kernel.trim()),
        cpu_model: None,
    }
}

fn identity(a: &RunArgs, aliases_bytes: &[u8], waivers_bytes: &[u8]) -> Result<Identity> {
    let mut bench = BTreeMap::new();
    if let Some(dir) = a.sd.parent() {
        for b in ["prx-bench-scan", "prx-bench-tool", "prx-bench-fetch"] {
            let p = dir.join(b);
            if p.is_file() {
                bench.insert(Label::new(b)?, file_sha256(&p)?);
            }
        }
    }
    Ok(Identity {
        sd_commit: a.sd_commit.clone(),
        sd_sha256: file_sha256(&a.sd)?,
        bench_binaries: bench,
        arch: Arch::Aarch64,
        signatures: SignaturesIdentity {
            prxsd_commit: commit_of(&a.sigs)?,
            builtin_digest: digest_tree(&a.builtin)?,
            retro_commit: a.retro.as_ref().map(|(p, _)| commit_of(p)).transpose()?,
            retro_cutoff: a.retro.as_ref().map(|(_, d)| d.clone()),
        },
        clamav: ClamavIdentity {
            engine: clamav_engine(&a.clamscan)?,
            db_version: clamav_db_version(&a.clamav)?,
        },
        images: a.images.clone(),
        vm: vm_identity(&a.vm_name),
        threads: a.threads,
        aliases_sha256: Id::new(sha256_hex(aliases_bytes))?,
        types_sha256: Id::new(sha256_hex(TYPES_TOML.as_bytes()))?,
        waivers_sha256: Id::new(sha256_hex(waivers_bytes))?,
    })
}

/// One object found in a batch, before scanning.
#[derive(Debug, Clone)]
struct Pending {
    id: String,
    lineage: String,
    record: usize,
    delivery: usize,
    size: u64,
    status: ObjectStatus,
    ml: MlClass,
}

/// Per-split scan outcome of one batch.
#[derive(Default)]
struct SplitOutcome {
    results: BTreeMap<String, Kept>,
    failed: BTreeMap<String, ObjectStatus>,
}

const fn severity(s: ObjectStatus) -> u8 {
    match s {
        ObjectStatus::Crash => 3,
        ObjectStatus::Timeout => 2,
        ObjectStatus::Missing => 1,
        _ => 0,
    }
}

fn is_after(record: &ManifestRecord, cutoff: &Date) -> bool {
    record
        .first_seen
        .as_ref()
        .is_some_and(|t| t.date().days_since_epoch() > cutoff.days_since_epoch())
}

fn subset_dir(work: &Path, hashes: &BTreeSet<String>) -> io::Result<PathBuf> {
    let dir = work.join(".subset");
    std::fs::create_dir(&dir)?;
    for h in hashes {
        std::fs::hard_link(work.join(h), dir.join(h))?;
    }
    Ok(dir)
}

/// The scanning side of a run, behind a trait for tests.
pub trait Engines {
    fn sd(&mut self, split: &str) -> Box<dyn Scanner + '_>;
    fn clamscan(&mut self, work: &Path, files: usize) -> Result<clamscan::ClamOutput>;
}

/// The real engines: `sd` with one data directory per split, `clamscan`.
pub struct RealEngines {
    pub sd: PathBuf,
    pub data: PathBuf,
    pub threads: u32,
    pub clamscan: PathBuf,
    pub clamav: PathBuf,
}

impl Engines for RealEngines {
    fn sd(&mut self, split: &str) -> Box<dyn Scanner + '_> {
        Box::new(SdRunner {
            sd: self.sd.clone(),
            data_dir: self.data.join(split),
            threads: self.threads,
        })
    }

    fn clamscan(&mut self, work: &Path, files: usize) -> Result<clamscan::ClamOutput> {
        let (out, _) = clamscan::run(&self.clamscan, &self.clamav, work, time_limit(files))?;
        Ok(out)
    }
}

impl Scanner for Box<dyn Scanner + '_> {
    fn scan(&mut self, dir: &Path, files: usize) -> io::Result<(crate::proc::Ending, crate::sd::Parsed)> {
        (**self).scan(dir, files)
    }
}

/// The run's in-memory state.
pub struct Collected {
    pub objects: Vec<ObjectRecord>,
    pub resolved: Vec<ResolvedRecord>,
    pub counters: Counters,
    pub clean_totals: Option<CleanTotals>,
    pub summary: RunSummary,
    pub log: RunLog,
}

/// Inputs of the batch loop that do not depend on the engines.
pub struct Corpus<'a> {
    pub purpose: Purpose,
    pub records: &'a [ManifestRecord],
    pub sources: &'a SourcesFile,
    pub aliases: &'a BTreeMap<String, Label>,
    pub classifier: &'a Classifier,
    pub plans: &'a [SplitPlan],
    pub corpus: &'a Path,
    pub work: &'a Path,
}

#[allow(clippy::too_many_lines)]
/// Runs every batch and collects the object records.
pub fn collect(c: &Corpus<'_>, engines: &mut dyn Engines) -> Result<Collected> {
    let clean = c
        .records
        .iter()
        .all(|r| matches!(r.corpus_kind, CorpusKind::Clean | CorpusKind::ModelClean));
    let mut log = RunLog::default();
    let mut counters = Counters::default();
    let mut items = Vec::new();
    for (i, r) in c.records.iter().enumerate() {
        let (di, d) = if clean {
            (0, r.deliveries.first().context("record without delivery")?)
        } else {
            let d = decrypt::choose_delivery(c.purpose, r, c.sources).map_err(|e| anyhow!("{e}"))?;
            let di = r.deliveries.iter().position(|x| std::ptr::eq(x, d)).unwrap_or(0);
            (di, d)
        };
        let size = std::fs::symlink_metadata(c.corpus.join(&d.delivered_path)).map_or(0, |m| m.len());
        let ml = splits::ml_class(ml_engine_allowed(d, c.sources), SD_HAS_ML_SWITCH);
        items.push(((i, di), ml, size));
    }
    let batches = splits::plan_batches(&items, BATCH_OBJECTS, BATCH_BYTES);
    let mut store = HashStore::open(c.work)?;
    let mut objects = Vec::new();
    let mut resolved = Vec::new();
    let mut summary = RunSummary::default();
    let mut clean_totals = CleanTotals {
        objects: 0,
        files: 0,
        bytes: 0,
    };
    let mut seen_files: BTreeSet<String> = BTreeSet::new();
    for (class, batch) in batches {
        summary.batches += 1;
        let mut pending: Vec<Pending> = Vec::new();
        for (ri, di) in batch {
            let r = c.records.get(ri).context("record index")?;
            let d: &Delivery = r.deliveries.get(di).context("delivery index")?;
            let path = c.corpus.join(&d.delivered_path);
            if clean {
                clean_totals.objects += 1;
                let file = File::open(&path).with_context(|| "open clean object".to_owned())?;
                let exp = Expander::new(&mut store, Limits::default()).expand_object(file, d.source_ref.as_str())?;
                counters.skipped_links += exp.counters.skipped_links;
                counters.skipped_specials += exp.counters.skipped_specials;
                counters.oversize_member += exp.counters.oversize_member;
                counters.corrupt += exp.counters.corrupt_members;
                for e in exp.entries {
                    pending.push(Pending {
                        id: e.sha256,
                        lineage: e.lineage,
                        record: ri,
                        delivery: di,
                        size: e.size,
                        status: ObjectStatus::Ok,
                        ml: class,
                    });
                }
                continue;
            }
            let bytes = File::open(&path)
                .map_err(|e| decrypt::DecryptError::Io(e.kind().to_string()))
                .and_then(|f| decrypt::read_delivery(f, d.delivered_sha256.as_str()));
            let fallback = r
                .object_sha256
                .as_ref()
                .unwrap_or(&d.delivered_sha256)
                .as_str()
                .to_owned();
            let corrupt_obj = |status| Pending {
                id: fallback.clone(),
                lineage: d.source_ref.as_str().to_owned(),
                record: ri,
                delivery: di,
                size: 0,
                status,
                ml: class,
            };
            let Ok(bytes) = bytes else {
                counters.corrupt += 1;
                pending.push(corrupt_obj(ObjectStatus::Corrupt));
                continue;
            };
            let mut out = decrypt::decrypt(c.purpose, d, c.sources, &bytes, &mut store).map_err(|e| anyhow!("{e}"))?;
            // A record that names one member of a multi-member archive
            // (the manifest has one record per member) takes only that one.
            if let Some(want) = d.member {
                out.members.retain(|m| m.index == want);
                out.oversize.retain(|&i| i == want);
                out.corrupt.retain(|&i| i == want);
            }
            counters.unencrypted_member += u64::from(out.unencrypted);
            counters.oversize_member += out.oversize.len() as u64;
            counters.corrupt += out.corrupt.len() as u64;
            if out.structure_error || out.unencrypted > 0 || (out.members.is_empty() && !out.corrupt.is_empty()) {
                pending.push(corrupt_obj(ObjectStatus::Corrupt));
                continue;
            }
            if out.members.is_empty() && !out.oversize.is_empty() {
                pending.push(corrupt_obj(ObjectStatus::OversizeMember));
                continue;
            }
            let single = out.members.len() == 1;
            for m in out.members {
                let lin = if single {
                    d.source_ref.as_str().to_owned()
                } else {
                    lineage::child(d.source_ref.as_str(), format!("member-{}", m.index).as_bytes())
                };
                let mismatch = single && r.object_sha256.as_ref().is_some_and(|o| o.as_str() != m.sha256);
                if mismatch {
                    counters.corrupt += 1;
                }
                resolved.push((d.delivered_sha256.clone(), m.index, m.sha256.clone(), m.size, mismatch));
                pending.push(Pending {
                    id: m.sha256,
                    lineage: lin,
                    record: ri,
                    delivery: di,
                    size: m.size,
                    status: if mismatch {
                        ObjectStatus::Corrupt
                    } else {
                        ObjectStatus::Ok
                    },
                    ml: class,
                });
            }
        }
        // Classify every stored file once.
        let mut types: BTreeMap<String, FileType> = BTreeMap::new();
        let hashes: BTreeSet<String> = pending
            .iter()
            .filter(|p| p.status == ObjectStatus::Ok)
            .map(|p| p.id.clone())
            .collect();
        for p in pending.iter().filter(|p| p.status == ObjectStatus::Ok) {
            if types.contains_key(&p.id) {
                continue;
            }
            let r = c.records.get(p.record).context("record index")?;
            let mut head = Vec::with_capacity(classify::HEAD);
            store
                .open_stored(&p.id)?
                .take(classify::HEAD as u64)
                .read_to_end(&mut head)?;
            let file_name = p.lineage.rsplit('/').next().and_then(lineage::decode_segment);
            let file_name = file_name.as_deref().and_then(|b| std::str::from_utf8(b).ok());
            let ft = c
                .classifier
                .classify(&head, file_name, r.source_file_type.as_ref().map(Label::as_str));
            types.insert(p.id.clone(), ft);
        }
        for p in &pending {
            if p.status == ObjectStatus::Ok && seen_files.insert(p.id.clone()) {
                clean_totals.files += 1;
                clean_totals.bytes += p.size;
            }
        }
        summary.files += hashes.len() as u64;
        // sd per split.
        let mut per_split: BTreeMap<String, SplitOutcome> = BTreeMap::new();
        for plan in c.plans {
            let split = plan.info.id.as_str();
            let subset: BTreeSet<String> = plan.info.cutoff.as_ref().map_or_else(
                || hashes.clone(),
                |cut| {
                    pending
                        .iter()
                        .filter(|p| p.status == ObjectStatus::Ok)
                        .filter(|p| c.records.get(p.record).is_some_and(|r| is_after(r, cut)))
                        .map(|p| p.id.clone())
                        .collect()
                },
            );
            if subset.is_empty() {
                continue;
            }
            let mut scanner = engines.sd(split);
            let outcome = if subset.len() == hashes.len() {
                scan_batch(&mut scanner, c.work, &subset)?
            } else {
                let dir = subset_dir(c.work, &subset)?;
                let o = scan_batch(&mut scanner, &dir, &subset);
                std::fs::remove_dir_all(&dir)?;
                o?
            };
            counters.unexpected_path += outcome.unexpected_path;
            per_split.insert(
                split.to_owned(),
                SplitOutcome {
                    results: outcome.results,
                    failed: outcome.failed,
                },
            );
        }
        let clam = if hashes.is_empty() {
            clamscan::ClamOutput::default()
        } else {
            engines.clamscan(c.work, hashes.len())?
        };
        counters.clamav_unparsed += clam.unparsed;
        // Object records.
        let mut seen_objects: BTreeSet<(String, String)> = BTreeSet::new();
        for p in pending {
            if !seen_objects.insert((p.id.clone(), p.lineage.clone())) {
                continue;
            }
            let r = c.records.get(p.record).context("record index")?;
            let d = r.deliveries.get(p.delivery).context("delivery index")?;
            let mut status = p.status;
            let mut verdicts = Verdicts::default();
            if status == ObjectStatus::Ok {
                for (split, o) in &per_split {
                    if let Some(k) = o.results.get(&p.id) {
                        verdicts.splits.insert(
                            detection_bench_schema::results::SplitId::new(split.as_str())?,
                            SplitVerdict {
                                level: k.level,
                                ml_engine_enabled: p.ml == MlClass::Enabled,
                                detections: k.detections.clone(),
                                elapsed_us: k.elapsed_us,
                            },
                        );
                    } else if let Some(f) = o.failed.get(&p.id)
                        && severity(*f) > severity(status)
                    {
                        status = *f;
                    }
                }
                verdicts.clamav = clam.verdicts.get(&p.id).map(|v| match v {
                    ClamVerdict::Clean => ClamavVerdict {
                        level: Level::Clean,
                        name: None,
                    },
                    ClamVerdict::Found(n) => ClamavVerdict {
                        level: Level::Malicious,
                        name: Some(Name::from_source(n)),
                    },
                });
                match status {
                    ObjectStatus::Crash => counters.crash += 1,
                    ObjectStatus::Timeout => counters.timeout += 1,
                    ObjectStatus::Missing => counters.missing += 1,
                    _ => {}
                }
            }
            let file_type = types.get(&p.id).copied().unwrap_or(FileType::Other);
            let tags: Vec<&str> = r.source_tags.iter().map(Label::as_str).collect();
            let rec = ObjectRecord {
                id: Id::new(p.id.as_str())?,
                kind: r.corpus_kind,
                lineage: Lineage::new(lineage::bounded(p.lineage))?,
                family: family(r, c.aliases),
                file_type,
                source_file_type: r.source_file_type.clone(),
                platform: classify::platform(file_type, &tags, r.platform),
                source: d.source.clone(),
                size: p.size,
                status,
                verdicts,
                model: None,
            };
            summary.objects += 1;
            let keep = !clean
                || rec.status != ObjectStatus::Ok
                || rec.verdicts.splits.values().any(|v| v.level != Level::Clean);
            if keep {
                objects.push(rec);
            }
        }
        store.clear()?;
        log.event(
            &now(),
            "info",
            "batch_done",
            &[
                ("batch", summary.batches.to_string()),
                ("files", hashes.len().to_string()),
            ],
        );
    }
    let mut resolved_records: Vec<ResolvedRecord> = Vec::new();
    resolved.sort();
    resolved.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
    for (delivered, member, sha, size, corrupt) in resolved {
        let ft = objects
            .iter()
            .find(|o| o.id.as_str() == sha)
            .map_or(FileType::Other, |o| o.file_type);
        resolved_records.push(ResolvedRecord {
            schema: RESOLVED_SCHEMA.to_owned(),
            delivered_sha256: delivered,
            member,
            object_sha256: Id::new(sha)?,
            size,
            file_type: ft,
            corrupt,
        });
    }
    Ok(Collected {
        objects,
        resolved: resolved_records,
        counters,
        clean_totals: clean.then_some(clean_totals),
        summary,
        log,
    })
}

/// Writes a new file with `O_CREAT|O_EXCL|O_NOFOLLOW`.
fn write_new(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    use rustix::fs::{Mode, OFlags};
    let fd = rustix::fs::open(
        dir.join(name),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o644),
    )
    .with_context(|| format!("create {name}"))?;
    let mut f = File::from(fd);
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

/// Builds the outputs from collected objects and writes them to `out`,
/// then to `final_dir` in one pass.
pub fn finish(
    a: &RunArgs,
    started: Timestamp,
    identity: Identity,
    col: Collected,
    plans: &[SplitPlan],
    waiver_text: &str,
) -> Result<()> {
    let clean = col.clean_totals.is_some();
    let mut results = ResultsFile {
        schema: RESULTS_SCHEMA.to_owned(),
        run: RunInfo {
            id: a.run_id.clone(),
            started,
            finished: now(),
            purpose: a.purpose,
        },
        identity,
        corpus: CorpusIdentity {
            mal_snapshot: (!clean).then(|| a.snapshot.clone()),
            mal_manifest_sha256: (!clean).then(|| a.manifest_sha256.clone()),
            clean_snapshot: clean.then(|| a.snapshot.clone()),
            clean_manifest_sha256: clean.then(|| a.manifest_sha256.clone()),
        },
        splits: plans.iter().map(|p| p.info.clone()).collect(),
        objects: col.objects,
        clean_totals: col.clean_totals,
        perf: None,
        counters: col.counters,
    };
    let results_bytes = write_document(&mut results)?;
    let mut files: Vec<(&str, Vec<u8>)> = vec![("results.json", results_bytes)];
    if !col.resolved.is_empty() {
        let mut lines = Vec::new();
        for mut r in col.resolved {
            lines.extend(write_line(&mut r)?);
        }
        files.push(("resolved.jsonl", lines));
    }
    let w = waivers::parse(waiver_text).map_err(|e| anyhow!("{e}"))?;
    let today = results.run.started.date();
    let b = baseline::derive(&results, &w, &today).map_err(anyhow::Error::msg)?;
    files.push(("summary.md", report::summary(&results, &b).into_bytes()));
    files.push((
        "baseline.json",
        baseline::derive_bytes(&results, &w, &today).map_err(anyhow::Error::msg)?,
    ));
    let mut log = col.log;
    log.event(
        &now(),
        "info",
        "run_done",
        &[
            ("objects", col.summary.objects.to_string()),
            ("batches", col.summary.batches.to_string()),
        ],
    );
    files.push(("run.log", log.finish(&now())));
    for (name, bytes) in &files {
        write_new(&a.out, name, bytes)?;
    }
    for (name, bytes) in &files {
        write_new(&a.final_dir, name, bytes)?;
    }
    Ok(())
}

/// The whole run.
pub fn run(args: &RunArgs) -> Result<RunSummary> {
    let started = now();
    // A signature tarball as delivered by sigs-fetch is unpacked into /data.
    let mut resolved_args = args.clone();
    resolved_args.sigs = crate::sigs::resolve(&args.sigs, &args.data).context("signature set")?;
    if let Some((p, d)) = &args.retro {
        resolved_args.retro = Some((
            crate::sigs::resolve(p, &args.data).context("retro signature set")?,
            d.clone(),
        ));
    }
    let a = &resolved_args;
    let records = load_manifest(&a.meta, &a.snapshot, &a.manifest_sha256)?;
    let sources_text = std::fs::read_to_string(a.meta.join("inbox/sources.toml")).unwrap_or_else(|_| {
        // A clean-only run may start before SOURCES.md is imported; every
        // ML use then stays forbidden.
        format!(
            "schema = \"{}\"\nsource = []\n",
            detection_bench_schema::sources::SCHEMA
        )
    });
    let sources = SourcesFile::parse(&sources_text)?;
    let aliases_bytes = std::fs::read(a.meta.join("inbox/aliases.toml")).unwrap_or_default();
    let aliases = if aliases_bytes.is_empty() {
        BTreeMap::new()
    } else {
        load_aliases(&aliases_bytes)?
    };
    let waiver_text = match &a.waivers {
        Some(p) => String::from_utf8(read_file(p, 16 * 1024 * 1024)?)?,
        None => String::new(),
    };
    let classifier = Classifier::parse(TYPES_TOML).map_err(anyhow::Error::msg)?;
    let retro = a.retro.as_ref();
    let plans = splits::plans(&a.splits, &a.sigs, retro).map_err(anyhow::Error::msg)?;
    for p in &plans {
        splits::prepare(p, &a.data, &a.sd, &a.builtin.join("yara"))?;
    }
    let identity = identity(a, &aliases_bytes, waiver_text.as_bytes())?;
    let corpus = Corpus {
        purpose: a.purpose,
        records: &records,
        sources: &sources,
        aliases: &aliases,
        classifier: &classifier,
        plans: &plans,
        corpus: &a.corpus,
        work: &a.work,
    };
    let mut engines = RealEngines {
        sd: a.sd.clone(),
        data: a.data.clone(),
        threads: a.threads,
        clamscan: a.clamscan.clone(),
        clamav: a.clamav.clone(),
    };
    let col = collect(&corpus, &mut engines)?;
    let summary = col.summary.clone();
    finish(a, started, identity, col, &plans, &waiver_text)?;
    Ok(summary)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::decrypt::tests::{aes_zip, delivery, sources};
    use crate::proc::Ending;
    use crate::sd::Parsed;
    use detection_bench_schema::enums::MlUse;

    const EICAR: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    /// A fake `sd`: Malicious for files containing the EICAR string, a
    /// crash for any batch containing `crash-me`.
    struct FakeSd;

    impl Scanner for FakeSd {
        fn scan(&mut self, dir: &Path, _files: usize) -> io::Result<(Ending, Parsed)> {
            let mut p = Parsed::default();
            for e in std::fs::read_dir(dir)? {
                let e = e?;
                if !e.file_type()?.is_file() {
                    continue;
                }
                let bytes = std::fs::read(e.path())?;
                if bytes.windows(8).any(|w| w == b"crash-me") {
                    return Ok((Ending::Signal(11), Parsed::default()));
                }
                let name = e.file_name().to_string_lossy().into_owned();
                let hit = bytes.windows(EICAR.len()).any(|w| w == EICAR);
                let det = if hit {
                    vec![detection_bench_schema::results::Detection {
                        layer: Label::new("hash").unwrap(),
                        name: Name::new("EICAR-Test-File").unwrap(),
                        severity: Label::new("high").unwrap(),
                        source: Label::new("builtin").unwrap(),
                        level_source: Label::new("rule_severity").unwrap(),
                    }]
                } else {
                    vec![]
                };
                p.results.insert(
                    name,
                    Kept {
                        level: if hit { Level::Malicious } else { Level::Clean },
                        detections: det,
                        elapsed_us: 1000,
                    },
                );
            }
            Ok((Ending::Exit(0), p))
        }
    }

    struct FakeEngines;

    impl Engines for FakeEngines {
        fn sd(&mut self, _split: &str) -> Box<dyn Scanner + '_> {
            Box::new(FakeSd)
        }

        fn clamscan(&mut self, work: &Path, _files: usize) -> Result<clamscan::ClamOutput> {
            let mut out = clamscan::ClamOutput::default();
            for e in std::fs::read_dir(work)? {
                let e = e?;
                if e.file_type()?.is_file() {
                    out.verdicts.insert(
                        e.file_name().to_string_lossy().into_owned(),
                        ClamVerdict::Found("Eicar-Signature".into()),
                    );
                }
            }
            Ok(out)
        }
    }

    fn mal_record(d: Delivery, sig: &str) -> ManifestRecord {
        let mut r = crate::decrypt::tests::record(vec![d]);
        r.source_signature = Some(Name::new(sig).unwrap());
        r.corpus_kind = CorpusKind::Malware;
        r
    }

    #[test]
    fn collect_decrypts_scans_and_bisects() {
        let corpus = tempfile::tempdir().unwrap();
        let work = tempfile::tempdir().unwrap();
        let mut records = Vec::new();
        let variants: Vec<Vec<u8>> = vec![
            EICAR.to_vec(),
            [EICAR, b"\nvariant-2"].concat(),
            b"crash-me plain bytes".to_vec(),
            b"harmless text".to_vec(),
        ];
        for (i, v) in variants.iter().enumerate() {
            let zip = aes_zip(&[(&format!("m{i}"), v.as_slice())], "infected");
            let d = delivery("mb", MlUse::Forbidden, false, &zip);
            let p = corpus.path().join(&d.delivered_path);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, &zip).unwrap();
            records.push(mal_record(d, if i < 2 { "EICAR" } else { "Other" }));
        }
        let src = sources(&[("mb", Some("forbidden"))]);
        let classifier = Classifier::parse(TYPES_TOML).unwrap();
        let mut aliases = BTreeMap::new();
        aliases.insert("eicar".to_owned(), Label::new("eicar-test").unwrap());
        let plans = splits::plans(&["all".into(), "builtin".into()], Path::new("/sigs/x"), None).unwrap();
        let c = Corpus {
            purpose: Purpose::Benchmark,
            records: &records,
            sources: &src,
            aliases: &aliases,
            classifier: &classifier,
            plans: &plans,
            corpus: corpus.path(),
            work: work.path(),
        };
        let col = collect(&c, &mut FakeEngines).unwrap();
        assert_eq!(col.objects.len(), 4);
        assert_eq!(col.resolved.len(), 4);
        let mal = col
            .objects
            .iter()
            .filter(|o| {
                o.verdicts
                    .splits
                    .get(&detection_bench_schema::results::SplitId::new("all").unwrap())
                    .is_some_and(|v| v.level == Level::Malicious)
            })
            .count();
        assert_eq!(mal, 2);
        assert_eq!(col.counters.crash, 1);
        assert!(col.objects.iter().any(|o| o.status == ObjectStatus::Crash));
        assert!(
            col.objects
                .iter()
                .all(|o| o.verdicts.splits.values().all(|v| !v.ml_engine_enabled))
        );
        assert!(col.objects.iter().any(|o| o.family.as_str() == "eicar-test"));
        assert!(
            col.objects
                .iter()
                .all(|o| o.verdicts.clamav.is_some() || o.status != ObjectStatus::Ok)
        );
        assert_eq!(
            std::fs::read_dir(work.path()).unwrap().count(),
            0,
            "work emptied after the batch"
        );
        // ML purpose refuses the forbidden source before anything is decrypted.
        let c_ml = Corpus {
            purpose: Purpose::Ml,
            ..c
        };
        assert!(collect(&c_ml, &mut FakeEngines).is_err());
    }

    #[test]
    fn aliases_and_family() {
        let a = load_aliases(b"[aliases]\n\"Mirai.B\" = \"mirai\"\n").unwrap();
        let mut r = crate::decrypt::tests::record(vec![delivery("mb", MlUse::Forbidden, false, b"x")]);
        r.source_signature = Some(Name::new("Mirai.B").unwrap());
        assert_eq!(family(&r, &a).as_str(), "mirai");
        r.source_signature = None;
        assert_eq!(family(&r, &a).as_str(), "unknown");
        assert!(load_aliases(b"[aliases]\n\"x\" = \"Not A Label\"\n").is_err());
    }
}
