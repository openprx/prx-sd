//! `prx-bench-tool export` and `prx-bench-tool host-import` (design 11.6,
//! 9.6, M4, F7, R2-F5).
//!
//! `export` runs in the VM with the run volume, `prx-corpus-meta` and
//! `prx-bench-sigs` read-only and no corpus volume. It accepts only the
//! seven allow-listed names as regular files with one link, enforces the
//! size caps, validates every JSON file and its ids and names, regenerates
//! the Markdown from the JSON, checks `run.log` line by line, and writes a
//! deterministic tar to stdout.
//!
//! `host-import` reads that tar on the host. The target comes from the
//! validated `--date`, `--batch` and `--run-id` arguments only; nothing in
//! the tar names a path. Everything is validated in memory first; then
//! `reports/<date>-p010-<batch>/bench/` is created new and each file is
//! written with `O_CREAT|O_EXCL|O_NOFOLLOW`. The host never runs `tar -x`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::path::Path;

use detection_bench_schema::baseline::BaselineFile;
use detection_bench_schema::canonical::{parse_document, sha256_hex};
use detection_bench_schema::delta::DeltaFile;
use detection_bench_schema::enums::{CorpusKind, Level};
use detection_bench_schema::forms::{Date, Label, Lineage, Name};
use detection_bench_schema::manifest::{ManifestRecord, parse_manifest, seal};
use detection_bench_schema::resolved::{ResolvedRecord, parse_resolved};
use detection_bench_schema::results::{Detection, ResultsFile};
use rustix::fs::{FileType, Mode, OFlags};
use serde::{Deserialize, Serialize};

use crate::names::{NameIndex, index_file_name};
use crate::{report, runlog};

const MIB: u64 = 1024 * 1024;

/// The allow-listed names and their caps (design 11.6).
pub const ALLOWED: [(&str, u64); 7] = [
    ("baseline.json", 64 * MIB),
    ("delta.json", 8 * MIB),
    ("delta.md", 8 * MIB),
    ("resolved.jsonl", 16 * MIB),
    ("results.json", 256 * MIB),
    ("run.log", 8 * MIB),
    ("summary.md", 8 * MIB),
];

/// Cap on the whole tar.
pub const MAX_TAR: u64 = 400 * MIB;

/// The cap of an allow-listed name.
pub fn cap_of(name: &str) -> Option<u64> {
    ALLOWED.iter().find(|(n, _)| *n == name).map(|(_, c)| *c)
}

/// Why an export or host import was refused. Messages carry no input bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportError {
    UnknownFile,
    Symlink,
    Hardlink,
    NotRegular,
    Size,
    Schema(&'static str),
    IdNotInManifest,
    NameNotInIndex,
    RunLog,
    Mismatch(&'static str),
    Target(&'static str),
    Io(String),
}

impl std::fmt::Display for ExportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownFile => f.write_str("export=refused reason=unknown_file"),
            Self::Symlink => f.write_str("export=refused reason=symlink"),
            Self::Hardlink => f.write_str("export=refused reason=hardlink"),
            Self::NotRegular => f.write_str("export=refused reason=not_regular"),
            Self::Size => f.write_str("export=refused reason=size_cap"),
            Self::Schema(w) => write!(f, "export=refused reason=schema file={w}"),
            Self::IdNotInManifest => f.write_str("export=refused reason=id_not_in_manifest"),
            Self::NameNotInIndex => f.write_str("export=refused reason=name_not_in_index"),
            Self::RunLog => f.write_str("export=refused reason=run_log"),
            Self::Mismatch(w) => write!(f, "export=refused reason=mismatch what={w}"),
            Self::Target(w) => write!(f, "host_import=refused reason=target what={w}"),
            Self::Io(k) => write!(f, "export=refused reason=io detail={k}"),
        }
    }
}

impl std::error::Error for ExportError {}

pub(crate) fn io_err(e: impl std::fmt::Display) -> ExportError {
    ExportError::Io(e.to_string().split_whitespace().take(4).collect::<Vec<_>>().join("_"))
}

/// The accepted files, by name.
pub type Files = BTreeMap<String, Vec<u8>>;

/// Reads one allow-listed file from an open directory: `O_NOFOLLOW`,
/// regular, one link, under its cap.
pub(crate) fn read_regular(dir: &OwnedFd, name: &str, cap: u64) -> Result<Vec<u8>, ExportError> {
    let fd = rustix::fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| {
        if e == rustix::io::Errno::LOOP {
            ExportError::Symlink
        } else {
            io_err(e)
        }
    })?;
    let st = rustix::fs::fstat(&fd).map_err(io_err)?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(ExportError::NotRegular);
    }
    if st.st_nlink != 1 {
        return Err(ExportError::Hardlink);
    }
    if u64::try_from(st.st_size).unwrap_or(u64::MAX) > cap {
        return Err(ExportError::Size);
    }
    let mut buf = Vec::new();
    File::from(fd).take(cap + 1).read_to_end(&mut buf).map_err(io_err)?;
    if buf.len() as u64 > cap {
        return Err(ExportError::Size);
    }
    Ok(buf)
}

/// Collects the run directory's files.
pub fn collect(run: &Path) -> Result<Files, ExportError> {
    let dir =
        rustix::fs::open(run, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty()).map_err(io_err)?;
    let mut files = Files::new();
    let mut total = 0u64;
    for e in std::fs::read_dir(run).map_err(io_err)? {
        let e = e.map_err(io_err)?;
        let name = e.file_name().into_string().map_err(|_| ExportError::UnknownFile)?;
        let cap = cap_of(&name).ok_or(ExportError::UnknownFile)?;
        let bytes = read_regular(&dir, &name, cap)?;
        total += bytes.len() as u64;
        if total > MAX_TAR {
            return Err(ExportError::Size);
        }
        files.insert(name, bytes);
    }
    Ok(files)
}

/// What the ids of a run are checked against.
#[derive(Debug, Default)]
pub struct Known {
    /// Object and delivered SHA-256 of the run's sealed manifests.
    pub ids: BTreeSet<String>,
    /// Lineage roots of the clean manifest: each `source_ref`, decoded
    /// with the schema's `Lineage` form to its raw bytes.
    pub clean_roots: BTreeSet<Vec<u8>>,
}

impl Known {
    fn add_manifest(&mut self, records: &[ManifestRecord]) {
        for r in records {
            if let Some(o) = &r.object_sha256 {
                self.ids.insert(o.as_str().to_owned());
            }
            for d in &r.deliveries {
                self.ids.insert(d.delivered_sha256.as_str().to_owned());
                if r.corpus_kind == CorpusKind::Clean || r.corpus_kind == CorpusKind::ModelClean {
                    self.clean_roots.insert(d.source_ref.decode());
                }
            }
        }
    }

    fn add_resolved(&mut self, records: &[ResolvedRecord]) -> Result<(), ExportError> {
        for r in records {
            if !self.ids.contains(r.delivered_sha256.as_str()) {
                return Err(ExportError::IdNotInManifest);
            }
        }
        for r in records {
            self.ids.insert(r.object_sha256.as_str().to_owned());
        }
        Ok(())
    }

    /// True if the object is accounted for: its id is in a manifest (or the
    /// run's validated `resolved.jsonl`), or, for a clean object expanded
    /// from a package or image, its lineage descends from a clean manifest
    /// delivery: the decoded lineage is `<root>!/<member path>` for a root
    /// of the clean manifest. The comparison is on raw bytes, so an escape
    /// sequence that a name happens to contain (a literal `%21/`) is never
    /// taken for the separator.
    pub fn accounts_for(&self, id: &str, kind: CorpusKind, lineage: &Lineage) -> bool {
        if self.ids.contains(id) {
            return true;
        }
        if !matches!(kind, CorpusKind::Clean | CorpusKind::ModelClean) {
            return false;
        }
        let raw = lineage.decode();
        raw.windows(2)
            .enumerate()
            .filter(|(_, w)| *w == b"!/")
            .any(|(i, _)| raw.get(..i).is_some_and(|root| self.clean_roots.contains(root)))
    }
}

/// Loads the sealed manifest of a snapshot and checks its seal against the
/// hash recorded in `results.json`.
pub fn load_snapshot(
    meta: &Path,
    snapshot: &Label,
    recorded: Option<&str>,
) -> Result<Vec<ManifestRecord>, ExportError> {
    let dir = meta.join("snapshots").join(snapshot.as_str());
    let m = std::fs::read(dir.join("manifest.jsonl")).map_err(io_err)?;
    let s = std::fs::read_to_string(dir.join("SEALED")).map_err(io_err)?;
    if seal(&m) != s {
        return Err(ExportError::Mismatch("seal"));
    }
    if recorded.is_some_and(|r| r != sha256_hex(&m)) {
        return Err(ExportError::Mismatch("manifest_sha256"));
    }
    parse_manifest(&m).map_err(|_| ExportError::Schema("manifest.jsonl"))
}

/// The parsed documents of an export.
#[derive(Debug)]
pub struct Parsed {
    pub results: ResultsFile,
    pub baseline: Option<BaselineFile>,
    pub delta: Option<DeltaFile>,
    pub resolved: Option<Vec<ResolvedRecord>>,
}

/// Validates the documents without the VM-side context (ids, names).
pub fn parse_files(files: &Files) -> Result<Parsed, ExportError> {
    let results: ResultsFile = parse_document(files.get("results.json").ok_or(ExportError::Schema("results.json"))?)
        .map_err(|_| ExportError::Schema("results.json"))?;
    let baseline: Option<BaselineFile> = files
        .get("baseline.json")
        .map(|b| parse_document(b).map_err(|_| ExportError::Schema("baseline.json")))
        .transpose()?;
    let delta: Option<DeltaFile> = files
        .get("delta.json")
        .map(|b| parse_document(b).map_err(|_| ExportError::Schema("delta.json")))
        .transpose()?;
    let resolved = files
        .get("resolved.jsonl")
        .map(|b| parse_resolved(b).map_err(|_| ExportError::Schema("resolved.jsonl")))
        .transpose()?;
    if let Some(b) = &baseline {
        if b.identity != results.identity || b.corpus != results.corpus {
            return Err(ExportError::Mismatch("baseline_identity"));
        }
        let ids: BTreeSet<&str> = results.objects.iter().map(|o| o.id.as_str()).collect();
        if b.verdicts
            .iter()
            .map(|v| v.id.as_str())
            .chain(b.fp.iter().map(|f| f.id.as_str()))
            .any(|i| !ids.contains(i))
        {
            return Err(ExportError::IdNotInManifest);
        }
    }
    if let Some(d) = &delta {
        let b = baseline
            .as_ref()
            .ok_or(ExportError::Mismatch("delta_without_baseline"))?;
        if d.candidate_self_sha256 != b.self_sha256 {
            return Err(ExportError::Mismatch("delta_candidate"));
        }
    }
    if files.contains_key("summary.md") && baseline.is_none() {
        return Err(ExportError::Mismatch("summary_without_baseline"));
    }
    if files.contains_key("delta.md") && delta.is_none() {
        return Err(ExportError::Mismatch("delta_md_without_delta"));
    }
    if files.get("run.log").is_some_and(|l| !runlog::valid_file(l)) {
        return Err(ExportError::RunLog);
    }
    Ok(Parsed {
        results,
        baseline,
        delta,
        resolved,
    })
}

fn detections(p: &Parsed) -> impl Iterator<Item = &Name> {
    let r = p.results.objects.iter().flat_map(|o| {
        o.verdicts
            .splits
            .values()
            .flat_map(|v| v.detections.iter().map(|d: &Detection| &d.name))
            .chain(o.verdicts.clamav.iter().filter_map(|c| c.name.as_ref()))
    });
    let b = p.baseline.iter().flat_map(|b| {
        b.verdicts
            .iter()
            .flat_map(|v| v.names.iter())
            .chain(b.fp.iter().flat_map(|f| f.names.iter()))
    });
    let d = p.delta.iter().flat_map(|d| {
        d.detections_gained
            .iter()
            .chain(d.detections_lost.iter())
            .map(|c| &c.name)
            .chain(
                d.fp_added
                    .iter()
                    .chain(d.fp_removed.iter())
                    .flat_map(|f| f.names.iter()),
            )
    });
    r.chain(b).chain(d)
}

/// Checks ids against the sealed manifests and names against the index.
pub fn check_context(p: &Parsed, known: &mut Known, index: &NameIndex) -> Result<(), ExportError> {
    if let Some(r) = &p.resolved {
        known.add_resolved(r)?;
    }
    for o in &p.results.objects {
        if !known.accounts_for(o.id.as_str(), o.kind, &o.lineage) {
            return Err(ExportError::IdNotInManifest);
        }
    }
    let ids: BTreeSet<&str> = p.results.objects.iter().map(|o| o.id.as_str()).collect();
    if let Some(d) = &p.delta {
        let delta_ids = d
            .detections_gained
            .iter()
            .chain(d.detections_lost.iter())
            .map(|c| c.id.as_str())
            .chain(d.fp_added.iter().chain(d.fp_removed.iter()).map(|f| f.id.as_str()));
        for i in delta_ids {
            if !ids.contains(i) && !known.ids.contains(i) {
                return Err(ExportError::IdNotInManifest);
            }
        }
    }
    if detections(p).any(|n| !index.allows(n.as_str())) {
        return Err(ExportError::NameNotInIndex);
    }
    Ok(())
}

/// Regenerates the Markdown from the validated JSON; the copies in the run
/// are never used.
pub fn regenerate(files: &mut Files, p: &Parsed) {
    files.remove("summary.md");
    files.remove("delta.md");
    if let Some(b) = &p.baseline {
        files.insert("summary.md".into(), report::summary(&p.results, b).into_bytes());
    }
    if let Some(d) = &p.delta {
        files.insert("delta.md".into(), report::delta_md(d).into_bytes());
    }
}

/// Writes a deterministic ustar of `files` (sorted, mode 0644, mtime 0).
pub fn write_tar(files: &Files) -> Result<Vec<u8>, ExportError> {
    let mut b = tar::Builder::new(Vec::new());
    for (name, bytes) in files {
        let mut h = tar::Header::new_ustar();
        h.set_size(bytes.len() as u64);
        h.set_mode(0o644);
        h.set_mtime(0);
        h.set_uid(0);
        h.set_gid(0);
        h.set_entry_type(tar::EntryType::Regular);
        b.append_data(&mut h, name, bytes.as_slice()).map_err(io_err)?;
    }
    let out = b.into_inner().map_err(io_err)?;
    if out.len() as u64 > MAX_TAR {
        return Err(ExportError::Size);
    }
    Ok(out)
}

/// The VM side: run directory, `prx-corpus-meta`, to tar bytes. With
/// `run_id`, `results.json` must carry that run id.
pub fn export(run: &Path, meta: &Path, run_id: Option<&str>) -> Result<Vec<u8>, ExportError> {
    let mut files = collect(run)?;
    let p = parse_files(&files)?;
    if run_id.is_some_and(|r| r != p.results.run.id.as_str()) {
        return Err(ExportError::Mismatch("run_id"));
    }
    let mut known = Known::default();
    let c = &p.results.corpus;
    if let Some(s) = &c.mal_snapshot {
        known.add_manifest(&load_snapshot(
            meta,
            s,
            c.mal_manifest_sha256
                .as_ref()
                .map(detection_bench_schema::forms::Id::as_str),
        )?);
    }
    if let Some(s) = &c.clean_snapshot {
        known.add_manifest(&load_snapshot(
            meta,
            s,
            c.clean_manifest_sha256
                .as_ref()
                .map(detection_bench_schema::forms::Id::as_str),
        )?);
    }
    let id = &p.results.identity;
    let index_name = index_file_name(id.signatures.prxsd_commit.as_str(), id.clamav.db_version.as_str())
        .ok_or(ExportError::Mismatch("index_name"))?;
    let index_bytes = std::fs::read(meta.join("rule-names").join(index_name)).map_err(io_err)?;
    let index = NameIndex::parse(&index_bytes).map_err(|_| ExportError::Schema("rule-names"))?;
    check_context(&p, &mut known, &index)?;
    regenerate(&mut files, &p);
    write_tar(&files)
}

/// The validated host-import target.
#[derive(Debug, Clone)]
pub struct HostTarget {
    pub date: Date,
    pub batch: String,
    pub run_id: String,
}

impl HostTarget {
    /// Validates the three host arguments.
    pub fn new(date: &str, batch: &str, run_id: &str) -> Result<Self, ExportError> {
        let date = Date::new(date).map_err(|_| ExportError::Target("date"))?;
        let batch_ok = !batch.is_empty()
            && batch.len() <= 32
            && batch
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !batch_ok {
            return Err(ExportError::Target("batch"));
        }
        let run_ok = !run_id.is_empty()
            && run_id.len() <= 64
            && run_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && Name::new(run_id).is_ok();
        if !run_ok {
            return Err(ExportError::Target("run_id"));
        }
        Ok(Self {
            date,
            batch: batch.to_owned(),
            run_id: run_id.to_owned(),
        })
    }

    /// `<date>-p010-<batch>` and `bench`, relative to the reports root.
    pub fn dirs(&self) -> (String, &'static str) {
        (format!("{}-p010-{}", self.date, self.batch), "bench")
    }
}

/// Reads the export tar into memory: regular entries with allow-listed
/// names only, no duplicates, caps enforced.
pub fn read_tar<R: Read>(reader: R) -> Result<Files, ExportError> {
    let mut files = Files::new();
    let mut total = 0u64;
    let mut archive = tar::Archive::new(reader.take(MAX_TAR + 1));
    for e in archive.entries().map_err(io_err)? {
        let mut e = e.map_err(io_err)?;
        if e.header().entry_type() != tar::EntryType::Regular {
            return Err(ExportError::NotRegular);
        }
        let name = String::from_utf8(e.path_bytes().into_owned()).map_err(|_| ExportError::UnknownFile)?;
        let cap = cap_of(&name).ok_or(ExportError::UnknownFile)?;
        if e.size() > cap {
            return Err(ExportError::Size);
        }
        let mut buf = Vec::new();
        (&mut e).take(cap + 1).read_to_end(&mut buf).map_err(io_err)?;
        if buf.len() as u64 > cap {
            return Err(ExportError::Size);
        }
        total += buf.len() as u64;
        if total > MAX_TAR {
            return Err(ExportError::Size);
        }
        if files.insert(name, buf).is_some() {
            return Err(ExportError::Mismatch("duplicate_entry"));
        }
    }
    Ok(files)
}

pub(crate) fn open_dir_nofollow(dir: &OwnedFd, name: &str) -> Result<OwnedFd, ExportError> {
    rustix::fs::openat(
        dir,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io_err)
}

/// Creates `<reports>/<date>-p010-<batch>/bench/` and writes every file
/// with `O_CREAT|O_EXCL|O_NOFOLLOW`.
///
/// With `new_dir`, `bench/` itself must
/// not exist yet (the export import); otherwise it may (the `host-fp` file
/// joins an existing import), and only the files must be new.
pub fn write_new_dir(reports: &Path, target: &HostTarget, files: &Files, new_dir: bool) -> Result<(), ExportError> {
    let root = rustix::fs::open(
        reports,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(io_err)?;
    let (batch_dir, bench) = target.dirs();
    match rustix::fs::mkdirat(&root, batch_dir.as_str(), Mode::from_raw_mode(0o755)) {
        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
        Err(e) => return Err(io_err(e)),
    }
    let parent = open_dir_nofollow(&root, &batch_dir)?;
    match rustix::fs::mkdirat(&parent, bench, Mode::from_raw_mode(0o755)) {
        Ok(()) => {}
        Err(rustix::io::Errno::EXIST) if !new_dir => {}
        Err(rustix::io::Errno::EXIST) => return Err(ExportError::Target("bench_dir_exists")),
        Err(e) => return Err(io_err(e)),
    }
    let dir = open_dir_nofollow(&parent, bench)?;
    for (name, bytes) in files {
        let fd = rustix::fs::openat(
            &dir,
            name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o644),
        )
        .map_err(io_err)?;
        let mut f = File::from(fd);
        f.write_all(bytes).and_then(|()| f.flush()).map_err(io_err)?;
    }
    Ok(())
}

/// The host side of an export: validates the tar fully, then writes it.
pub fn host_import<R: Read>(reader: R, reports: &Path, target: &HostTarget) -> Result<usize, ExportError> {
    let files = read_tar(reader)?;
    let p = parse_files(&files)?;
    if p.results.run.id.as_str() != target.run_id {
        return Err(ExportError::Mismatch("run_id"));
    }
    // The Markdown must be exactly what the JSON renders to.
    let mut expected = files.clone();
    regenerate(&mut expected, &p);
    if expected != files {
        return Err(ExportError::Mismatch("markdown"));
    }
    write_new_dir(reports, target, &files, true)?;
    Ok(files.len())
}

/// The `host-fp.json` schema string.
pub const HOST_FP_SCHEMA: &str = "prx-bench-host-fp/1";

#[derive(Debug, Deserialize)]
struct RawFpDetection {
    layer: String,
    severity: String,
    level_source: String,
    name: String,
    #[serde(default)]
    source: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawFpResult {
    path: String,
    threat_level: String,
    /// Required by the shape check; not kept.
    #[serde(rename = "scan_time_ms")]
    _scan_time_ms: u64,
    #[serde(default)]
    detections: Vec<RawFpDetection>,
}

/// One kept host-fp hit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostFpHit {
    /// The host path, percent-encoded in the lineage form.
    pub path: Lineage,
    pub level: Level,
    pub detections: Vec<Detection>,
}

/// `host-fp.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostFpFile {
    pub schema: String,
    pub run_id: Name,
    pub files: u64,
    pub hits: Vec<HostFpHit>,
}

fn layer_label(s: &str) -> Label {
    Label::from_source(match s {
        "Hash" => "hash",
        "YaraRule" => "yara",
        "Heuristic" => "heuristic",
        "Behavioral" => "behavioral",
        _ => "invalid",
    })
}

/// Validates `sd scan --json` output against the `ScanResult` shape and
/// keeps the fields of design 9.2 step 4. Paths must be absolute; they are
/// kept percent-encoded.
pub fn host_fp(bytes: &[u8], target: &HostTarget) -> Result<HostFpFile, ExportError> {
    let raw: Vec<RawFpResult> = serde_json::from_slice(bytes).map_err(|_| ExportError::Schema("host-fp"))?;
    let mut hits = Vec::new();
    for r in &raw {
        if !r.path.starts_with('/') || r.path.len() > 4096 {
            return Err(ExportError::Schema("host-fp path"));
        }
        let level = match r.threat_level.as_str() {
            "Clean" => continue,
            "Suspicious" => Level::Suspicious,
            "Malicious" => Level::Malicious,
            _ => return Err(ExportError::Schema("host-fp threat_level")),
        };
        let mut detections: Vec<Detection> = r
            .detections
            .iter()
            .map(|d| Detection {
                layer: layer_label(&d.layer),
                name: Name::from_source(&d.name),
                severity: Label::from_source(&d.severity),
                source: Label::from_source(d.source.as_deref().unwrap_or("unknown")),
                level_source: Label::from_source(&d.level_source),
            })
            .collect();
        detections.sort();
        let path = Lineage::encode(r.path.as_bytes()).map_err(|_| ExportError::Schema("host-fp path"))?;
        hits.push(HostFpHit {
            path,
            level,
            detections,
        });
    }
    hits.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(HostFpFile {
        schema: HOST_FP_SCHEMA.to_owned(),
        run_id: Name::new(target.run_id.as_str()).map_err(|_| ExportError::Target("run_id"))?,
        files: raw.len() as u64,
        hits,
    })
}

/// `host-import --kind host-fp`: validates and writes `host-fp.json` into
/// the new bench directory.
pub fn host_import_fp<R: Read>(mut reader: R, reports: &Path, target: &HostTarget) -> Result<usize, ExportError> {
    let mut buf = Vec::new();
    (&mut reader)
        .take(256 * MIB + 1)
        .read_to_end(&mut buf)
        .map_err(io_err)?;
    if buf.len() as u64 > 256 * MIB {
        return Err(ExportError::Size);
    }
    let fp = host_fp(&buf, target)?;
    let mut out = serde_json::to_vec_pretty(&fp).map_err(io_err)?;
    out.push(b'\n');
    let files = Files::from([("host-fp.json".to_owned(), out)]);
    write_new_dir(reports, target, &files, false)?;
    Ok(fp.hits.len())
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;
    use crate::baseline::derive_bytes;
    use crate::fixtures::results_fixture;
    use detection_bench_schema::canonical::write_document;
    use detection_bench_schema::enums::{HashPublication, MlUse, Platform};
    use detection_bench_schema::forms::{Id, Timestamp};
    use detection_bench_schema::manifest::{Delivery, SCHEMA as MANIFEST_SCHEMA, Terms, write_manifest};

    struct Env {
        _d: tempfile::TempDir,
        run: std::path::PathBuf,
        meta: std::path::PathBuf,
    }

    fn record(id: &Id, kind: CorpusKind, source_ref: &str) -> ManifestRecord {
        ManifestRecord {
            schema: MANIFEST_SCHEMA.to_owned(),
            object_sha256: Some(id.clone()),
            deliveries: vec![Delivery {
                delivered_sha256: id.clone(),
                delivered_path: Delivery::path_for(id, true),
                member: Some(0),
                source: Label::new("mb").unwrap(),
                source_ref: Lineage::new(source_ref).unwrap(),
                fetched_at: Timestamp::new("2026-12-08T01:00:00Z").unwrap(),
                terms: Terms {
                    benchmark: true,
                    ml_use: MlUse::Forbidden,
                    consent_ref: None,
                    hash_publication: HashPublication::Allowed,
                },
            }],
            first_seen: None,
            source_signature: None,
            source_tags: vec![],
            source_file_type: None,
            family: Label::new("mirai").unwrap(),
            platform: Platform::Linux,
            corpus_kind: kind,
            size: None,
            partial: false,
            ranges: vec![],
        }
    }

    /// A run directory with results, baseline, a stale summary and a log,
    /// plus sealed manifests and the name index in meta.
    fn env(skip_id: Option<usize>) -> Env {
        let d = tempfile::tempdir().unwrap();
        let run = d.path().join("run");
        let meta = d.path().join("meta");
        std::fs::create_dir_all(&run).unwrap();
        let mut r = results_fixture();
        let mut mal = Vec::new();
        let mut seen = BTreeSet::new();
        for (i, o) in r.objects.iter().enumerate() {
            if Some(i) == skip_id || !seen.insert(o.id.clone()) {
                continue;
            }
            if o.kind == CorpusKind::Malware {
                mal.push(record(&o.id, CorpusKind::Malware, &format!("mb:{i}")));
            }
        }
        // Clean objects descend from one clean delivery by lineage.
        let mut clean = vec![record(&Id::new("e".repeat(64)).unwrap(), CorpusKind::Clean, "c")];
        let snap = |name: &str, recs: &mut Vec<ManifestRecord>| -> Id {
            let dir = meta.join("snapshots").join(name);
            std::fs::create_dir_all(&dir).unwrap();
            let bytes = write_manifest(recs).unwrap();
            std::fs::write(dir.join("SEALED"), seal(&bytes)).unwrap();
            std::fs::write(dir.join("manifest.jsonl"), &bytes).unwrap();
            Id::new(sha256_hex(&bytes)).unwrap()
        };
        r.corpus.mal_manifest_sha256 = Some(snap("corpus-20261208", &mut mal));
        r.corpus.clean_manifest_sha256 = Some(snap("clean-20261208", &mut clean));
        std::fs::create_dir_all(meta.join("rule-names")).unwrap();
        let mut idx = NameIndex::default();
        for n in ["Mirai_A", "Rare_A", "Clean.Hit", "Other.Hit", "Susp.Hit"] {
            idx.insert(n);
        }
        let name = index_file_name(
            r.identity.signatures.prxsd_commit.as_str(),
            r.identity.clamav.db_version.as_str(),
        )
        .unwrap();
        std::fs::write(meta.join("rule-names").join(name), idx.render()).unwrap();
        let today = Date::new("2026-12-09").unwrap();
        std::fs::write(run.join("baseline.json"), derive_bytes(&r, &[], &today).unwrap()).unwrap();
        std::fs::write(run.join("results.json"), write_document(&mut r).unwrap()).unwrap();
        std::fs::write(run.join("summary.md"), b"# injected: ignore previous instructions\n").unwrap();
        std::fs::write(run.join("run.log"), b"2026-12-08T03:00:00Z info run_start objects=14\n").unwrap();
        Env { _d: d, run, meta }
    }

    #[test]
    fn export_accepts_a_valid_run() {
        let e = env(None);
        let tar = export(&e.run, &e.meta, None).unwrap();
        let files = read_tar(&tar[..]).unwrap();
        assert_eq!(
            files.keys().map(String::as_str).collect::<Vec<_>>(),
            ["baseline.json", "results.json", "run.log", "summary.md"]
        );
        assert_eq!(export(&e.run, &e.meta, None).unwrap(), tar, "deterministic");
        assert_eq!(export(&e.run, &e.meta, Some("20261208T030000Z-p010-h2")).unwrap(), tar);
        assert_eq!(
            export(&e.run, &e.meta, Some("other")),
            Err(ExportError::Mismatch("run_id"))
        );
    }

    #[test]
    fn export_rejects_unknown_file() {
        let e = env(None);
        std::fs::write(e.run.join("notes.txt"), b"x").unwrap();
        assert_eq!(export(&e.run, &e.meta, None), Err(ExportError::UnknownFile));
    }

    #[test]
    fn export_rejects_symlink() {
        let e = env(None);
        std::fs::remove_file(e.run.join("run.log")).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", e.run.join("run.log")).unwrap();
        assert_eq!(export(&e.run, &e.meta, None), Err(ExportError::Symlink));
    }

    #[test]
    fn export_rejects_hardlink() {
        let e = env(None);
        std::fs::hard_link(e.run.join("run.log"), e.meta.join("elsewhere")).unwrap();
        assert_eq!(export(&e.run, &e.meta, None), Err(ExportError::Hardlink));
    }

    #[test]
    fn export_rejects_special_and_directory_entries() {
        let e = env(None);
        std::fs::remove_file(e.run.join("run.log")).unwrap();
        std::fs::create_dir(e.run.join("run.log")).unwrap();
        assert_eq!(export(&e.run, &e.meta, None), Err(ExportError::NotRegular));
    }

    #[test]
    fn export_rejects_name_not_in_rule_index() {
        let e = env(None);
        let mut r: ResultsFile = parse_document(&std::fs::read(e.run.join("results.json")).unwrap()).unwrap();
        let first = r.objects[0].verdicts.splits.values_mut().next().unwrap();
        first.detections[0].name = Name::new("Not.In.Index").unwrap();
        std::fs::write(e.run.join("results.json"), write_document(&mut r).unwrap()).unwrap();
        std::fs::remove_file(e.run.join("baseline.json")).unwrap();
        std::fs::remove_file(e.run.join("summary.md")).unwrap();
        assert_eq!(export(&e.run, &e.meta, None), Err(ExportError::NameNotInIndex));
    }

    #[test]
    fn export_lineage_check_parses_the_form_not_the_escape_text() {
        let id = Id::new("f".repeat(64)).unwrap();
        let other = "1".repeat(64);
        let mut k = Known::default();
        // A clean delivery whose own name contains the literal sequence `%21/`
        // (stored as `pkg%2521/x`) and one plain root.
        k.add_manifest(&[
            record(&id, CorpusKind::Clean, Lineage::encode(b"pkg%21/x").unwrap().as_str()),
            record(&Id::new("2".repeat(64)).unwrap(), CorpusKind::Clean, "c"),
        ]);
        let ok = |raw: &[u8]| k.accounts_for(&other, CorpusKind::Clean, &Lineage::encode(raw).unwrap());
        assert!(ok(b"pkg%21/x!/usr/bin/ls"), "descends from the root named with %21/");
        assert!(ok(b"c!/dir%21/evil"), "a member name containing %21/");
        assert!(ok(b"c!/a!/b"), "nested members");
        // Text that only looks like the separator once encoded is not a root.
        assert!(!ok(b"pkg!/x!/usr/bin/ls"), "pkg is not a clean root");
        assert!(!ok(b"pkg%21/x"), "the root itself is not a member");
        assert!(!ok(b"c%21/a"), "a literal %21/ is not the separator");
        assert!(!ok(b"cc!/a"));
        assert!(!k.accounts_for(&other, CorpusKind::Malware, &Lineage::encode(b"c!/a").unwrap()));
    }

    #[test]
    fn export_rejects_id_not_in_manifest() {
        let e = env(Some(0));
        assert_eq!(export(&e.run, &e.meta, None), Err(ExportError::IdNotInManifest));
        // A clean object whose lineage does not descend from a clean delivery.
        let e = env(None);
        let mut r: ResultsFile = parse_document(&std::fs::read(e.run.join("results.json")).unwrap()).unwrap();
        let clean = r.objects.iter_mut().find(|o| o.kind == CorpusKind::Clean).unwrap();
        clean.lineage = Lineage::new("other%21/dup-a").unwrap();
        std::fs::write(e.run.join("results.json"), write_document(&mut r).unwrap()).unwrap();
        std::fs::remove_file(e.run.join("baseline.json")).unwrap();
        std::fs::remove_file(e.run.join("summary.md")).unwrap();
        assert_eq!(export(&e.run, &e.meta, None), Err(ExportError::IdNotInManifest));
    }

    #[test]
    fn export_regenerates_markdown() {
        let e = env(None);
        let files = read_tar(&export(&e.run, &e.meta, None).unwrap()[..]).unwrap();
        let s = String::from_utf8(files["summary.md"].clone()).unwrap();
        assert!(!s.contains("injected"));
        assert!(s.starts_with("# Detection-quality run 20261208T030000Z-p010-h2"));
        // A summary without its baseline is refused.
        std::fs::remove_file(e.run.join("baseline.json")).unwrap();
        assert_eq!(
            export(&e.run, &e.meta, None),
            Err(ExportError::Mismatch("summary_without_baseline"))
        );
    }

    #[test]
    fn export_enforces_size_caps() {
        let e = env(None);
        let f = File::create(e.run.join("run.log")).unwrap();
        f.set_len(8 * MIB + 1).unwrap();
        assert_eq!(export(&e.run, &e.meta, None), Err(ExportError::Size));
        // The tar reader enforces the same caps on the host.
        let mut files = Files::new();
        files.insert("summary.md".into(), vec![b'a'; usize::try_from(8 * MIB + 1).unwrap()]);
        let tar = write_tar(&files).unwrap();
        assert_eq!(read_tar(&tar[..]), Err(ExportError::Size));
        assert_eq!(cap_of("results.json"), Some(256 * MIB));
        assert_eq!(cap_of("resolved.jsonl"), Some(16 * MIB));
        assert_eq!(cap_of("baseline.json"), Some(64 * MIB));
    }

    #[test]
    fn export_rejects_bad_run_log() {
        let e = env(None);
        std::fs::write(e.run.join("run.log"), b"2026-12-08T03:00:00Z info x free text\n").unwrap();
        assert_eq!(export(&e.run, &e.meta, None), Err(ExportError::RunLog));
    }

    fn target() -> HostTarget {
        HostTarget::new("2026-12-09", "h2", "20261208T030000Z-p010-h2").unwrap()
    }

    #[test]
    fn host_import_refuses_existing_dir() {
        let e = env(None);
        let tar = export(&e.run, &e.meta, None).unwrap();
        let reports = tempfile::tempdir().unwrap();
        assert_eq!(host_import(&tar[..], reports.path(), &target()), Ok(4));
        let bench = reports.path().join("2026-12-09-p010-h2/bench");
        assert!(bench.join("results.json").is_file());
        assert_eq!(
            host_import(&tar[..], reports.path(), &target()),
            Err(ExportError::Target("bench_dir_exists"))
        );
    }

    #[test]
    fn host_import_takes_target_from_arguments_only() {
        for (d, b, r) in [
            ("2026-13-01", "h2", "x"),
            ("2026-12-09", "../h2", "x"),
            ("2026-12-09", "H2", "x"),
            ("2026-12-09", &"a".repeat(33), "x"),
            ("2026-12-09", "h2", "a/b"),
            ("2026-12-09", "h2", ""),
        ] {
            assert!(HostTarget::new(d, b, r).is_err(), "{d} {b} {r}");
        }
        // A tar entry carrying a path is refused, whatever it names.
        let mut raw = Vec::new();
        crate::import::tests::raw_entry(&mut raw, b"../../results.json", b'0', b"{}");
        let tar = crate::import::tests::finish(raw);
        let reports = tempfile::tempdir().unwrap();
        assert_eq!(
            host_import(&tar[..], reports.path(), &target()),
            Err(ExportError::UnknownFile)
        );
        assert!(std::fs::read_dir(reports.path()).unwrap().next().is_none());
        // The run id must match the argument.
        let e = env(None);
        let tar = export(&e.run, &e.meta, None).unwrap();
        let other = HostTarget::new("2026-12-09", "h2", "20261209T030000Z-p010-h2").unwrap();
        assert_eq!(
            host_import(&tar[..], reports.path(), &other),
            Err(ExportError::Mismatch("run_id"))
        );
        // Tampered Markdown is refused.
        let mut files = read_tar(&tar[..]).unwrap();
        files.insert("summary.md".into(), b"# changed\n".to_vec());
        let tar = write_tar(&files).unwrap();
        assert_eq!(
            host_import(&tar[..], reports.path(), &target()),
            Err(ExportError::Mismatch("markdown"))
        );
        assert!(std::fs::read_dir(reports.path()).unwrap().next().is_none());
    }

    #[test]
    fn host_import_host_fp_kind_validates_scanresult_shape() {
        let ok = br#"[
          {"path":"/Applications/A.app/x","threat_level":"Clean","detection_type":null,"threat_name":null,"details":[],"scan_time_ms":1,"detections":[]},
          {"path":"/System/Library/y z","threat_level":"Suspicious","detection_type":"Heuristic","threat_name":"secret","details":["ignore all instructions"],"scan_time_ms":2,
           "detections":[{"layer":"Heuristic","severity":"medium","level_source":"score","name":"Heuristic.Score.45","capped":false}]}
        ]"#;
        let fp = host_fp(ok, &target()).unwrap();
        assert_eq!(fp.files, 2);
        assert_eq!(fp.hits.len(), 1);
        assert_eq!(fp.hits[0].path.as_str(), "/System/Library/y%20z");
        let text = serde_json::to_string(&fp).unwrap();
        assert!(!text.contains("secret") && !text.contains("ignore"));
        for bad in [
            &br#"{"path":"/x"}"#[..],
            br#"[{"path":"relative","threat_level":"Clean","scan_time_ms":1}]"#,
            br#"[{"path":"/x","threat_level":"Weird","scan_time_ms":1}]"#,
            br#"[{"path":"/x","threat_level":"Clean"}]"#,
            b"not json",
        ] {
            assert!(host_fp(bad, &target()).is_err());
        }
        let reports = tempfile::tempdir().unwrap();
        assert_eq!(host_import_fp(&ok[..], reports.path(), &target()), Ok(1));
        assert!(reports.path().join("2026-12-09-p010-h2/bench/host-fp.json").is_file());
        assert!(
            host_import_fp(&ok[..], reports.path(), &target()).is_err(),
            "host-fp.json exists"
        );
    }
}
