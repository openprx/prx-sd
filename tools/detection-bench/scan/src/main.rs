//! `prx-bench-scan` (design P010-H 4.3, 9, 18.1 item 5).
//!
//! Subcommands: `scan` (the default run of 9.1), `synth-corpus`,
//! `gen-models`, `selftest-crash` and `selfcheck`. Output is counts and
//! fixed status lines only.
#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand, ValueEnum};
use detection_bench_schema::enums::Purpose;
use detection_bench_schema::forms::{Commit, Date, Digest, Id, Label, Name};

use detection_bench_scan::{gen_models, run, selftest_crash, sigs, synth, workdir};

#[derive(Parser)]
#[command(name = "prx-bench-scan", about = "Detection-quality harness scanner (P010-H)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum PurposeArg {
    Benchmark,
    Ml,
}

#[derive(clap::Args)]
struct ScanCmd {
    #[arg(long, value_enum)]
    purpose: PurposeArg,
    #[arg(long)]
    run_id: String,
    #[arg(long)]
    snapshot: String,
    #[arg(long)]
    manifest_sha256: String,
    /// Object root: `/corpus` for malicious snapshots, `/clean` for clean ones.
    #[arg(long, default_value = "/corpus")]
    corpus: PathBuf,
    #[arg(long, default_value = "/meta")]
    meta: PathBuf,
    #[arg(long)]
    sd: PathBuf,
    #[arg(long)]
    sd_commit: String,
    /// `/sigs/prxsd/<commit>` (directory) or `/sigs/prxsd/<commit>.tar.gz`.
    #[arg(long)]
    sigs: PathBuf,
    /// `/sigs/prxsd-builtin/<sd-commit>`.
    #[arg(long)]
    builtin: PathBuf,
    #[arg(long)]
    retro_sigs: Option<PathBuf>,
    #[arg(long)]
    retro_cutoff: Option<String>,
    #[arg(long, value_delimiter = ',', default_value = "all,builtin,nohash")]
    splits: Vec<String>,
    #[arg(long)]
    clamav: PathBuf,
    #[arg(long, default_value = "/usr/bin/clamscan")]
    clamscan: PathBuf,
    #[arg(long, default_value = "/work")]
    work: PathBuf,
    #[arg(long, default_value = "/data")]
    data: PathBuf,
    #[arg(long, default_value = "/out")]
    out: PathBuf,
    #[arg(long = "final", default_value = "/results")]
    final_dir: PathBuf,
    #[arg(long, default_value_t = 6)]
    threads: u32,
    /// `name=sha256:<hex>`, repeated.
    #[arg(long = "image")]
    images: Vec<String>,
    #[arg(long, default_value = "prx-bench")]
    vm_name: String,
    #[arg(long)]
    waivers: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Cmd {
    /// One scan run (design 9.1, 9.2).
    Scan(Box<ScanCmd>),
    /// Synthetic malicious snapshot for dry runs (design R2-F2).
    SynthCorpus {
        #[arg(long, default_value = "/corpus-synth")]
        corpus: PathBuf,
        #[arg(long, default_value = "/meta")]
        meta: PathBuf,
        #[arg(long)]
        date: String,
        #[arg(long, default_value_t = 200)]
        count: u32,
        #[arg(long, default_value_t = 1)]
        seed: u64,
    },
    /// Writes allow-listed generated models to a directory (P011 fixtures).
    GenModels {
        #[arg(long)]
        seed: u64,
        #[arg(long, default_value_t = 6)]
        count: usize,
        #[arg(long)]
        out: PathBuf,
    },
    /// Crashes on purpose, holding an EICAR buffer: the core-dump check.
    SelftestCrash,
    /// Start-up isolation self-check (design 9.4).
    Selfcheck,
}

fn main() -> ExitCode {
    // First, before any child exists: a compromised `sd` or `clamscan` of the same UID must not be able to
    // open this process's `/proc/<pid>/fd` (audit MF3). The child runner checks the flag again.
    if let Err(e) = detection_bench_selfcheck::set_not_dumpable() {
        eprintln!("prx-bench-scan: set_not_dumpable: {e}");
        return ExitCode::from(2);
    }
    match dispatch(Cli::parse().cmd) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            if let Some(s) = e.chain().find_map(|c| c.downcast_ref::<sigs::SigsError>()) {
                // The fixed status line of a refused signature set.
                println!("{s}");
            }
            eprintln!("prx-bench-scan: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn selfcheck(print: bool) -> bool {
    report(&detection_bench_selfcheck::run(), print)
}

fn report(r: &detection_bench_selfcheck::Report, print: bool) -> bool {
    if print {
        for l in &r.lines {
            println!("{l}");
        }
    }
    for f in &r.failures {
        println!("selfcheck_failure={f}");
    }
    r.passed()
}

fn parse_images(list: &[String]) -> Result<BTreeMap<Label, Digest>> {
    list.iter()
        .map(|s| {
            let (n, d) = s.split_once('=').context("--image is name=sha256:<hex>")?;
            Ok((Label::new(n)?, Digest::new(d)?))
        })
        .collect()
}

#[allow(clippy::too_many_lines)]
fn dispatch(cmd: Cmd) -> Result<bool> {
    match cmd {
        Cmd::Selfcheck => {
            let ok = selfcheck(true);
            println!("selfcheck={}", if ok { "pass" } else { "fail" });
            Ok(ok)
        }
        Cmd::SelftestCrash => {
            if !selfcheck(false) {
                bail!("isolation self-check failed");
            }
            let e = selftest_crash::crash();
            bail!("selftest-crash did not crash: {e}")
        }
        Cmd::GenModels { seed, count, out } => {
            if !selfcheck(false) {
                bail!("isolation self-check failed");
            }
            let models = gen_models::generate(seed, count);
            for (i, g) in models.iter().enumerate() {
                gen_models::check_generated(g).map_err(|e| anyhow::anyhow!("{e:?}"))?;
                let path = out.join(format!("{i:03}-{}.{}", g.recipe, g.bucket));
                std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                    .and_then(|mut f| std::io::Write::write_all(&mut f, &g.bytes))
                    .with_context(|| format!("write {}", path.display()))?;
            }
            println!("gen_models=written count={}", models.len());
            Ok(true)
        }
        Cmd::SynthCorpus {
            corpus,
            meta,
            date,
            count,
            seed,
        } => {
            if !selfcheck(false) {
                bail!("isolation self-check failed");
            }
            let date = Date::new(date)?;
            let (name, sha) = synth::synth(&corpus, &meta, &date, count, seed)?;
            println!("synth=written snapshot={name} manifest_sha256={sha}");
            Ok(true)
        }
        Cmd::Scan(cmd) => {
            let ScanCmd {
                purpose,
                run_id,
                snapshot,
                manifest_sha256,
                corpus,
                meta,
                sd,
                sd_commit,
                sigs,
                builtin,
                retro_sigs,
                retro_cutoff,
                splits,
                clamav,
                clamscan,
                work,
                data,
                out,
                final_dir,
                threads,
                images,
                vm_name,
                waivers,
            } = *cmd;
            // One probe serves the self-check and the working-directory check (A3.3).
            let observed = detection_bench_selfcheck::probe();
            if !report(&detection_bench_selfcheck::evaluate(&observed), false) {
                bail!("isolation self-check failed");
            }
            let tmp = workdir::tmpdir();
            let dests = [work.as_path(), data.as_path(), out.as_path(), tmp.as_path()];
            if let Some(d) = workdir::first_not_writable(&observed.mounts, &observed.writable, &dests) {
                println!("workdir_not_writable={}", d.display());
                bail!("working directory not writable");
            }
            let retro = match (retro_sigs, retro_cutoff) {
                (Some(p), Some(d)) => Some((p, Date::new(d)?)),
                (None, None) => None,
                _ => bail!("--retro-sigs and --retro-cutoff go together"),
            };
            if threads == 0 || threads > 64 {
                bail!("--threads must be 1 to 64");
            }
            let args = run::RunArgs {
                purpose: match purpose {
                    PurposeArg::Benchmark => Purpose::Benchmark,
                    PurposeArg::Ml => Purpose::Ml,
                },
                run_id: Name::new(run_id)?,
                snapshot: Label::new(snapshot)?,
                manifest_sha256: Id::new(manifest_sha256)?,
                corpus,
                meta,
                sd,
                sd_commit: Commit::new(sd_commit)?,
                sigs,
                builtin,
                retro,
                splits,
                clamav,
                clamscan,
                work,
                data,
                out,
                final_dir,
                threads,
                images: parse_images(&images)?,
                vm_name: Label::new(vm_name)?,
                waivers,
            };
            let s = run::run(&args)?;
            println!(
                "scan=done objects={} batches={} files={}",
                s.objects, s.batches, s.files
            );
            Ok(true)
        }
    }
}
