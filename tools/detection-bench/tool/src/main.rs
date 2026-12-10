//! `prx-bench-tool` (design P010-H 4.3, 11, 12, 15.4, 17.3, 18.1 item 6).
//!
//! Output is counts, hashes of harness files and fixed refusal reasons only;
//! no command prints file content, member names, patterns or matched bytes.
//! Exit codes: 0 pass, 1 check failed, 2 usage or I/O error.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};

use detection_bench_schema::baseline::BaselineFile;
use detection_bench_schema::canonical::{parse_document, write_document};
use detection_bench_schema::forms::Date;
use detection_bench_schema::results::{ResultsFile, SplitId};
use detection_bench_schema::sources::{SourcesFile, extract_front_matter};
use detection_bench_tool::{baseline, compare, features, names, report, retain, rules, validate, waivers};

/// Fixed container paths (design 3.4, `ops/bench/run-step.sh`).
const TARGET: &str = "/target";
const META: &str = "/meta";
const SIGS: &str = "/sigs";
const RESULTS: &str = "/results";
const CORPUS: &str = "/corpus";
const CLEAN: &str = "/clean";

#[derive(Parser)]
#[command(name = "prx-bench-tool", about = "Detection-quality harness tool (P010-H)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum ImportKind {
    Src,
    Builtin,
    Sources,
    Resolved,
    Baseline,
    /// A clean pins file, to `inbox/<name>.toml` (needs `--name`).
    Pins,
    /// The family alias table, to `inbox/aliases.toml`.
    Aliases,
}

#[derive(Clone, Copy, ValueEnum)]
enum HostKind {
    Export,
    HostFp,
    /// A sealed manifest from `export --manifest`, to `--dest/<snapshot>.jsonl`.
    Manifest,
}

#[derive(Clone, Copy, ValueEnum)]
enum Journal {
    Persistent,
    Volatile,
}

#[derive(Subcommand)]
enum Cmd {
    /// Start-up isolation self-check (design 3.4).
    Selfcheck,
    /// Inbound copy from stdin into `/target` (design 11.6).
    Import {
        #[arg(long, value_enum)]
        kind: ImportKind,
        /// Exact byte count on stdin.
        #[arg(long)]
        size: u64,
        /// SHA-256 of the `src` or `builtin` tar.
        #[arg(long)]
        sha256: Option<String>,
        /// The 40-hex commit of a `builtin` tar (its directory name).
        #[arg(long)]
        commit: Option<String>,
        /// The pins set name of a `pins` file (`[a-z0-9-]{1,32}`).
        #[arg(long)]
        name: Option<String>,
    },
    /// Validated tar of the run volume to stdout (design 11.6), or with
    /// `--manifest` the checked manifest of one sealed snapshot.
    Export {
        #[arg(long, required_unless_present = "manifest", conflicts_with = "manifest")]
        run: Option<String>,
        /// A sealed snapshot ID: its `manifest.jsonl`, unchanged, to stdout.
        #[arg(long)]
        manifest: Option<String>,
    },
    /// Host side of an export, of a host-fp scan, or of a manifest (design 11.6, 9.6).
    HostImport {
        #[arg(long, value_enum, default_value = "export")]
        kind: HostKind,
        #[arg(long)]
        date: Option<String>,
        #[arg(long)]
        batch: Option<String>,
        #[arg(long)]
        run_id: Option<String>,
        /// The workspace `reports/` directory.
        #[arg(long)]
        reports: Option<PathBuf>,
        /// `manifest`: the snapshot ID.
        #[arg(long)]
        snapshot: Option<String>,
        /// `manifest`: the expected SHA-256, from `bench/corpus/snapshots.jsonl`.
        #[arg(long)]
        sha256: Option<String>,
        /// `manifest`: the workspace `bench/corpus/manifests/` directory.
        #[arg(long)]
        dest: Option<PathBuf>,
    },
    /// Validate one document.
    Validate { kind: String, file: PathBuf },
    /// Build the rule-name index in `/meta/rule-names/` (design 11.6).
    IndexNames {
        #[arg(long)]
        prxsd_commit: String,
        #[arg(long)]
        sd_commit: String,
        #[arg(long)]
        clamav_dir: String,
    },
    /// Derive `baseline.json` from `results.json` (design 11.3).
    Baseline {
        #[arg(long)]
        results: PathBuf,
        #[arg(long)]
        waivers: PathBuf,
        /// Waiver expiry is judged on this date (the run date).
        #[arg(long)]
        date: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Gates and delta of two baselines (design 11.4).
    Compare {
        #[arg(long)]
        base: PathBuf,
        #[arg(long)]
        candidate: PathBuf,
        #[arg(long)]
        out_json: PathBuf,
        #[arg(long)]
        out_md: PathBuf,
    },
    /// Render `summary.md` (design 11.5).
    Report {
        #[arg(long)]
        results: PathBuf,
        #[arg(long)]
        baseline: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Keep the last three sealed snapshots (design 7).
    Retain {
        #[arg(long)]
        dry_run: bool,
    },
    /// Hash sweep of the VM locations; a `hashes` frame on stdin (design 15.4).
    Sweep {
        #[arg(long, value_enum, default_value = "persistent")]
        journal: Journal,
    },
    /// Leak scan of the VM locations; a `patterns` frame on stdin (design 17.3).
    LeakScan {
        #[arg(long, value_enum, default_value = "persistent")]
        journal: Journal,
    },
    /// Per-rule table of one split.
    Rules {
        #[arg(long)]
        results: PathBuf,
        #[arg(long, default_value = "all")]
        split: String,
    },
    /// Tar of the image's own file system into `/clean` (design 3.4).
    SnapshotRootfs {
        #[arg(long)]
        image_ref: String,
    },
    /// Training-input check against a sealed manifest (design 5.4).
    CheckFeatures {
        #[arg(long)]
        features: PathBuf,
        #[arg(long)]
        manifest: PathBuf,
        #[arg(long)]
        sealed: PathBuf,
        #[arg(long)]
        sources: PathBuf,
    },
}

/// The outcome of a command: pass or a failed check.
enum Outcome {
    Pass,
    Fail,
}

fn main() -> ExitCode {
    // No other process of the same UID may open this process's `/proc/<pid>/fd` (audit MF3).
    if let Err(e) = detection_bench_selfcheck::set_not_dumpable() {
        eprintln!("prx-bench-tool: set_not_dumpable: {e}");
        return ExitCode::from(2);
    }
    let cli = Cli::parse();
    match run(cli.cmd) {
        Ok(Outcome::Pass) => ExitCode::SUCCESS,
        Ok(Outcome::Fail) => ExitCode::from(1),
        Err(e) => {
            eprintln!("prx-bench-tool: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>> {
    let f = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut buf = Vec::new();
    f.take(cap + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > cap {
        bail!("{} exceeds {cap} bytes", path.display());
    }
    Ok(buf)
}

/// Writes a new output file; an existing file is never replaced.
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .with_context(|| format!("create {}", path.display()))?;
    f.write_all(bytes)?;
    Ok(())
}

const DOC_CAP: u64 = 256 * 1024 * 1024;

fn selfcheck() -> Outcome {
    let r = detection_bench_selfcheck::run();
    for l in &r.lines {
        println!("{l}");
    }
    for f in &r.failures {
        println!("selfcheck_failure={f}");
    }
    if r.passed() {
        println!("selfcheck=pass");
        Outcome::Pass
    } else {
        println!("selfcheck=fail");
        Outcome::Fail
    }
}

/// The start-up self-check (design 9.4) for every command whose process runs
/// in a `default` or `vm-scan` container, before it reads any input
/// (Amendment H1-A2, A2.2.6).
fn require_selfcheck() -> Result<()> {
    if matches!(selfcheck(), Outcome::Fail) {
        bail!("isolation self-check failed");
    }
    Ok(())
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[allow(clippy::too_many_lines)]
fn run(cmd: Cmd) -> Result<Outcome> {
    match cmd {
        Cmd::Selfcheck => Ok(selfcheck()),
        Cmd::Import {
            kind,
            size,
            sha256,
            commit,
            name,
        } => import(kind, size, sha256.as_deref(), commit.as_deref(), name.as_deref()),
        Cmd::Export { run, manifest } => match (run, manifest) {
            (Some(run), None) => export(&run),
            (None, Some(snapshot)) => export_manifest(&snapshot),
            _ => bail!("give exactly one of --run and --manifest"),
        },
        Cmd::HostImport {
            kind,
            date,
            batch,
            run_id,
            reports,
            snapshot,
            sha256,
            dest,
        } => {
            if matches!(kind, HostKind::Manifest) {
                if date.is_some() || batch.is_some() || run_id.is_some() || reports.is_some() {
                    bail!("--date, --batch, --run-id and --reports are not accepted with --kind manifest");
                }
                let (Some(snapshot), Some(sha256), Some(dest)) = (snapshot, sha256, dest) else {
                    bail!("--kind manifest needs --snapshot, --sha256 and --dest");
                };
                host_import_manifest(&snapshot, &sha256, &dest)
            } else {
                if snapshot.is_some() || sha256.is_some() || dest.is_some() {
                    bail!("--snapshot, --sha256 and --dest are accepted only with --kind manifest");
                }
                let (Some(date), Some(batch), Some(run_id), Some(reports)) = (date, batch, run_id, reports) else {
                    bail!("--date, --batch, --run-id and --reports are required");
                };
                host_import(kind, &date, &batch, &run_id, &reports)
            }
        }
        Cmd::Validate { kind, file } => {
            let bytes = read_capped(&file, DOC_CAP)?;
            match validate::validate(&kind, &bytes) {
                Ok(()) => {
                    println!("valid=yes");
                    Ok(Outcome::Pass)
                }
                Err(r) => {
                    println!("valid=no reason={r}");
                    Ok(Outcome::Fail)
                }
            }
        }
        Cmd::IndexNames {
            prxsd_commit,
            sd_commit,
            clamav_dir,
        } => index_names(&prxsd_commit, &sd_commit, &clamav_dir),
        Cmd::Baseline {
            results,
            waivers: wpath,
            date,
            out,
        } => {
            let r: ResultsFile = parse_document(&read_capped(&results, DOC_CAP)?).context("results.json")?;
            let text = String::from_utf8(read_capped(&wpath, 16 * 1024 * 1024)?)?;
            let w = waivers::parse(&text)?;
            let today = Date::new(date).context("date")?;
            let bytes = baseline::derive_bytes(&r, &w, &today).map_err(anyhow::Error::msg)?;
            write_new(&out, &bytes)?;
            println!("baseline=written waivers={}", w.len());
            Ok(Outcome::Pass)
        }
        Cmd::Compare {
            base,
            candidate,
            out_json,
            out_md,
        } => {
            let b: BaselineFile = parse_document(&read_capped(&base, DOC_CAP)?).context("base baseline")?;
            let c: BaselineFile = parse_document(&read_capped(&candidate, DOC_CAP)?).context("candidate baseline")?;
            let mut d = compare::compare(&b, &c);
            let md = report::delta_md(&d);
            write_new(&out_json, &write_document(&mut d)?)?;
            write_new(&out_md, md.as_bytes())?;
            for g in &d.gates {
                println!("gate={:?} status={:?} count={}", g.gate, g.status, g.count);
            }
            println!("comparable={}", if d.not_comparable.is_empty() { "yes" } else { "no" });
            Ok(Outcome::Pass)
        }
        Cmd::Report {
            results,
            baseline: bpath,
            out,
        } => {
            let r: ResultsFile = parse_document(&read_capped(&results, DOC_CAP)?).context("results.json")?;
            let b: BaselineFile = parse_document(&read_capped(&bpath, DOC_CAP)?).context("baseline.json")?;
            write_new(&out, report::summary(&r, &b).as_bytes())?;
            println!("summary=written");
            Ok(Outcome::Pass)
        }
        Cmd::Retain { dry_run } => {
            require_selfcheck()?;
            let c = retain::retain(Path::new(CORPUS), Path::new(META), dry_run)?;
            print!("{}", c.render());
            Ok(Outcome::Pass)
        }
        Cmd::Sweep { journal } => vm_scan(false, journal),
        Cmd::LeakScan { journal } => vm_scan(true, journal),
        Cmd::Rules { results, split } => {
            let r: ResultsFile = parse_document(&read_capped(&results, DOC_CAP)?).context("results.json")?;
            let s = SplitId::new(split).context("split")?;
            print!("{}", rules::render(&r, &s));
            Ok(Outcome::Pass)
        }
        Cmd::SnapshotRootfs { image_ref } => snapshot_rootfs(&image_ref),
        Cmd::CheckFeatures {
            features: f,
            manifest,
            sealed,
            sources,
        } => {
            let header = read_capped(&f, 64 * 1024 * 1024)?;
            let m = read_capped(&manifest, DOC_CAP)?;
            let s = String::from_utf8(read_capped(&sealed, 1024)?)?;
            let src_text = String::from_utf8(read_capped(&sources, 1024 * 1024)?)?;
            let src = SourcesFile::parse(extract_front_matter(&src_text).unwrap_or(&src_text))?;
            match features::check(&header, &m, &s, &src) {
                Ok(n) => {
                    println!("features=accepted objects={n}");
                    Ok(Outcome::Pass)
                }
                Err(e) => {
                    println!("{e}");
                    Ok(Outcome::Fail)
                }
            }
        }
    }
}

#[cfg(unix)]
fn import(
    kind: ImportKind,
    size: u64,
    sha256: Option<&str>,
    commit: Option<&str>,
    name: Option<&str>,
) -> Result<Outcome> {
    use detection_bench_tool::import as imp;
    if commit.is_some() && !matches!(kind, ImportKind::Builtin) {
        bail!("--commit is accepted only with --kind builtin");
    }
    if name.is_some() != matches!(kind, ImportKind::Pins) {
        bail!("--name is required with --kind pins and accepted only there");
    }
    require_selfcheck()?;
    let target = Path::new(TARGET);
    let mut stdin = std::io::stdin().lock();
    let r = match kind {
        ImportKind::Src => {
            let sha = sha256
                .filter(|s| is_hex(s, 64))
                .context("--sha256 of 64 lower-case hex is required for src")?;
            imp::import_src(&mut stdin, size, sha, target).map(|n| format!("import=ok kind=src entries={n}"))
        }
        ImportKind::Builtin => {
            let sha = sha256
                .filter(|s| is_hex(s, 64))
                .context("--sha256 of 64 lower-case hex is required for builtin")?;
            let commit = commit
                .filter(|c| is_hex(c, 40))
                .context("--commit of 40 lower-case hex is required for builtin")?;
            imp::import_builtin(&mut stdin, size, sha, commit, target)
                .map(|o| format!("import=ok kind=builtin entries={} existing={}", o.entries, o.existing))
        }
        ImportKind::Sources => imp::read_exact_size(&mut stdin, size, imp::MAX_DOC_BYTES)
            .and_then(|b| imp::import_sources(&b, target))
            .map(|()| "import=ok kind=sources".to_owned()),
        ImportKind::Resolved => imp::read_exact_size(&mut stdin, size, imp::MAX_INBOX_BYTES)
            .and_then(|b| imp::import_resolved(&b, target))
            .map(|n| {
                format!(
                    "import=ok kind=resolved file={} records={n}",
                    detection_bench_schema::resolved::INBOX_FILE
                )
            }),
        ImportKind::Pins => {
            let name = name.unwrap_or_default();
            imp::read_exact_size(&mut stdin, size, imp::MAX_INBOX_BYTES)
                .and_then(|b| imp::import_pins(&b, name, target))
                .map(|n| format!("import=ok kind=pins name={name} objects={n}"))
        }
        ImportKind::Aliases => imp::read_exact_size(&mut stdin, size, imp::MAX_INBOX_BYTES)
            .and_then(|b| imp::import_aliases(&b, target))
            .map(|n| format!("import=ok kind=aliases aliases={n}")),
        ImportKind::Baseline => imp::read_exact_size(&mut stdin, size, imp::MAX_DOC_BYTES)
            .and_then(|b| imp::import_baseline(&b, target))
            .map(|n| format!("import=ok kind=baseline file={n}")),
    };
    match r {
        Ok(line) => {
            println!("{line}");
            Ok(Outcome::Pass)
        }
        Err(e) => {
            println!("{e}");
            Ok(Outcome::Fail)
        }
    }
}

#[cfg(unix)]
fn export(run: &str) -> Result<Outcome> {
    require_selfcheck_quiet()?;
    match detection_bench_tool::export::export(Path::new(RESULTS), Path::new(META), Some(run)) {
        Ok(tar) => {
            std::io::stdout().lock().write_all(&tar)?;
            Ok(Outcome::Pass)
        }
        Err(e) => {
            eprintln!("{e}");
            Ok(Outcome::Fail)
        }
    }
}

/// `export --manifest`: the checked manifest bytes to stdout; refusals on
/// stderr, like the run export.
#[cfg(unix)]
fn export_manifest(snapshot: &str) -> Result<Outcome> {
    require_selfcheck_quiet()?;
    match detection_bench_tool::manifest_copy::export_manifest(Path::new(META), snapshot) {
        Ok(bytes) => {
            std::io::stdout().lock().write_all(&bytes)?;
            Ok(Outcome::Pass)
        }
        Err(e) => {
            eprintln!("{e}");
            Ok(Outcome::Fail)
        }
    }
}

/// `host-import --kind manifest` (host side, macOS build).
#[cfg(unix)]
#[allow(clippy::unnecessary_wraps)] // the same signature as its non-unix twin, which refuses with an error
fn host_import_manifest(snapshot: &str, sha256: &str, dest: &Path) -> Result<Outcome> {
    let stdin = std::io::stdin().lock();
    match detection_bench_tool::manifest_copy::host_import_manifest(stdin, dest, snapshot, sha256) {
        Ok(r) => {
            println!(
                "host_import=ok kind=manifest snapshot={snapshot} records={} existing={}",
                r.records,
                if r.existing { "yes" } else { "no" }
            );
            Ok(Outcome::Pass)
        }
        Err(e) => {
            println!("{e}");
            Ok(Outcome::Fail)
        }
    }
}

/// The export writes the tar to stdout, so its self-check reports only
/// failures, on stderr.
fn require_selfcheck_quiet() -> Result<()> {
    let r = detection_bench_selfcheck::run();
    if !r.passed() {
        for f in &r.failures {
            eprintln!("selfcheck_failure={f}");
        }
        bail!("isolation self-check failed");
    }
    Ok(())
}

#[cfg(unix)]
fn host_import(kind: HostKind, date: &str, batch: &str, run_id: &str, reports: &Path) -> Result<Outcome> {
    use detection_bench_tool::export::{HostTarget, host_import, host_import_fp};
    if !reports.is_absolute()
        || reports
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        bail!("--reports must be an absolute path without ..");
    }
    let target = HostTarget::new(date, batch, run_id)?;
    let stdin = std::io::stdin().lock();
    let r = match kind {
        HostKind::Export => host_import(stdin, reports, &target).map(|n| format!("host_import=ok files={n}")),
        HostKind::HostFp => {
            host_import_fp(stdin, reports, &target).map(|n| format!("host_import=ok kind=host-fp hits={n}"))
        }
        HostKind::Manifest => bail!("--kind manifest has its own arguments"),
    };
    match r {
        Ok(line) => {
            println!("{line}");
            Ok(Outcome::Pass)
        }
        Err(e) => {
            println!("{e}");
            Ok(Outcome::Fail)
        }
    }
}

fn index_names(prxsd: &str, sd: &str, clamav_dir: &str) -> Result<Outcome> {
    require_selfcheck()?;
    if !is_hex(prxsd, 40) || !is_hex(sd, 40) {
        bail!("commits must be 40 lower-case hex");
    }
    if clamav_dir.len() != 8 || !clamav_dir.bytes().all(|b| b.is_ascii_digit()) {
        bail!("--clamav-dir must be yyyymmdd");
    }
    let sigs = Path::new(SIGS);
    let mut index = names::NameIndex::default();
    // `sigs-fetch` stores the set as delivered, `prxsd/<commit>.tar.gz` (the fetcher has no tar code); an
    // unpacked `prxsd/<commit>/` directory is read when it exists.
    let prxsd_dir = sigs.join("prxsd").join(prxsd);
    let f1 = if std::fs::symlink_metadata(&prxsd_dir).is_ok_and(|m| m.is_dir()) {
        names::add_prxsd_dir(&mut index, &prxsd_dir)?
    } else {
        names::add_prxsd_tarball(&mut index, &sigs.join("prxsd").join(format!("{prxsd}.tar.gz")))?
    };
    let f2 = names::add_prxsd_dir(&mut index, &sigs.join("prxsd-builtin").join(sd))?;
    let mut version = None;
    let clam = sigs.join("clamav").join(clamav_dir);
    let mut dbs: Vec<PathBuf> = std::fs::read_dir(&clam)?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "cvd" || x == "cld"))
        .collect();
    dbs.sort();
    for db in &dbs {
        let v = names::add_clamav_db(&mut index, db)?;
        if db.file_stem().is_some_and(|s| s == "daily") {
            version = Some(v);
        }
    }
    let version = version.context("no daily.cvd or daily.cld")?;
    let file = names::index_file_name(prxsd, &version.to_string()).context("index name")?;
    let dir = Path::new(META).join("rule-names");
    std::fs::create_dir_all(&dir)?;
    let tmp = dir.join(format!(".{file}.part"));
    std::fs::write(&tmp, index.render())?;
    std::fs::rename(&tmp, dir.join(&file))?;
    println!(
        "index=written names={} prxsd_files={f1} builtin_files={f2} clamav_dbs={} db_version={version}",
        index.len(),
        dbs.len()
    );
    Ok(Outcome::Pass)
}

#[cfg(unix)]
fn vm_scan(leak: bool, journal: Journal) -> Result<Outcome> {
    use detection_bench_frame::{Deadlines, FrameType, read_stdin_frame};
    use detection_bench_tool::{vmscan, walk};
    // The self-check runs before any input is read (A2.2.6). The frame
    // reader closes (redirects) stdin right after the frame.
    require_selfcheck()?;
    let kind = if leak { FrameType::Patterns } else { FrameType::Hashes };
    let payload = read_stdin_frame(kind, &Deadlines::default()).map_err(|e| anyhow::anyhow!("frame: {e}"))?;
    let locations =
        walk::vm_locations(Path::new("/"), matches!(journal, Journal::Persistent)).context("vm-scan locations")?;
    let report = if leak {
        let patterns = vmscan::parse_patterns(payload.bytes()).map_err(anyhow::Error::msg)?;
        vmscan::leak_scan(&locations, &patterns)?
    } else {
        let hashes = vmscan::parse_hashes(payload.bytes()).map_err(anyhow::Error::msg)?;
        vmscan::sweep(&locations, &hashes)
    };
    print!("{}", report.render(if leak { "matches" } else { "hits" }));
    Ok(if report.ok() { Outcome::Pass } else { Outcome::Fail })
}

#[cfg(unix)]
fn snapshot_rootfs(image_ref: &str) -> Result<Outcome> {
    require_selfcheck()?;
    let own = std::fs::read_link("/proc/self/exe").unwrap_or_else(|_| PathBuf::from("/usr/local/bin/prx-bench-tool"));
    let (c, sha) = detection_bench_tool::rootfs::snapshot(Path::new("/"), Path::new(CLEAN), image_ref, &own)?;
    println!(
        "rootfs=written sha256={sha} files={} dirs={} links={} skipped_specials={} unreadable={} bytes={}",
        c.files, c.dirs, c.links, c.skipped_specials, c.unreadable, c.bytes
    );
    // Files the non-root snapshot user cannot read (for example /etc/shadow)
    // are missing from the clean coverage, not a failure; the count is in
    // the evidence line above.
    Ok(Outcome::Pass)
}

#[cfg(not(unix))]
fn import(_: ImportKind, _: u64, _: Option<&str>, _: Option<&str>, _: Option<&str>) -> Result<Outcome> {
    bail!("import needs a unix host")
}

#[cfg(not(unix))]
fn export(_: &str) -> Result<Outcome> {
    bail!("export needs a unix host")
}

#[cfg(not(unix))]
fn export_manifest(_: &str) -> Result<Outcome> {
    bail!("export needs a unix host")
}

#[cfg(not(unix))]
fn host_import_manifest(_: &str, _: &str, _: &Path) -> Result<Outcome> {
    bail!("host-import needs a unix host")
}

#[cfg(not(unix))]
fn host_import(_: HostKind, _: &str, _: &str, _: &str, _: &Path) -> Result<Outcome> {
    bail!("host-import needs a unix host")
}

#[cfg(not(unix))]
fn vm_scan(_: bool, _: Journal) -> Result<Outcome> {
    bail!("sweep and leak-scan need a unix host")
}

#[cfg(not(unix))]
fn snapshot_rootfs(_: &str) -> Result<Outcome> {
    bail!("snapshot-rootfs needs a unix host")
}
