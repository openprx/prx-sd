//! `prx-bench-fetch`: command-line entry of the harness fetcher (design P010-H 6, 15, 18.1 item 4).
//!
//! Output on stdout is status and count lines only; logs go to `<meta>/logs/fetch-<date>.log` (6.1), or to
//! stderr for the modes without a meta volume. Paths default to the container mount points of `run-step.sh`.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use detection_bench_fetch::clean::{self, CleanConfig, CleanOutcome, PinsFile};
use detection_bench_fetch::env::{Clock, SystemClock, TokioSleeper};
use detection_bench_fetch::http::ReqwestHttp;
use detection_bench_fetch::keyfmt::{AuthKey, KeyFormat, read_key_from_stdin};
use detection_bench_fetch::logging::{SharedWriter, subscriber};
use detection_bench_fetch::mb::{self, FailStats, MbConfig, Outcome};
use detection_bench_fetch::os::{self, OsConfig};
use detection_bench_fetch::redact::Redactor;
use detection_bench_fetch::store::{FetchState, Meta, ObjectStore, open_log};
use detection_bench_fetch::{egress, sigs, terms};
use detection_bench_schema::forms::{Commit, Date, Id, Label};
use parking_lot::Mutex;

#[derive(Parser)]
#[command(
    name = "prx-bench-fetch",
    version,
    about = "Detection-quality harness fetcher (network steps only)"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Source {
    Mb,
    Os,
}

#[derive(Subcommand)]
enum Cmd {
    /// Fetch encrypted archives from a malicious source into a snapshot (stdin: one `key` frame for `mb`).
    Fetch {
        #[arg(long, value_enum)]
        source: Source,
        #[arg(long, value_parser = label)]
        snapshot: Option<Label>,
        #[arg(long, default_value = "/meta")]
        meta: PathBuf,
        #[arg(long, default_value = "/corpus")]
        corpus: PathBuf,
        /// The previous sealed snapshot: objects already in it are not fetched again.
        #[arg(long, value_parser = label)]
        base: Option<Label>,
        /// The pinned `objective-see/Malware` commit (`os` only).
        #[arg(long, value_parser = commit)]
        commit: Option<Commit>,
        #[arg(long, default_value_t = 1500, value_parser = clap::value_parser!(u64).range(1..=1500))]
        daily_cap: u64,
        /// Trial mode: at most this many objects per source type.
        #[arg(long)]
        per_type_limit: Option<usize>,
        #[arg(long)]
        max_objects: Option<usize>,
        /// Read and check the key frame, print `key_length=<n>`, make no request (H1 dry-key test).
        #[arg(long)]
        dry_key: bool,
    },
    /// Seal a snapshot from the complete fetch states (plus the resolved base, if given).
    Seal {
        #[arg(long, value_parser = label)]
        snapshot: Label,
        #[arg(long, default_value = "/meta")]
        meta: PathBuf,
        #[arg(long, value_parser = label)]
        base: Option<Label>,
        /// Clean volume holding `rootfs/<sha256>.json` records; required with `--fat-image`.
        #[arg(long)]
        clean: Option<PathBuf>,
        /// A fat image to seal, `fat-<name>@sha256:<digest>`; repeated. Its rootfs record must be valid.
        #[arg(long = "fat-image")]
        fat_images: Vec<String>,
    },
    /// Fetch pinned clean objects from `inbox/<pins>.toml`.
    CleanFetch {
        #[arg(long, value_parser = label)]
        pins: Label,
        #[arg(long, value_parser = label)]
        snapshot: Label,
        #[arg(long, default_value = "/meta")]
        meta: PathBuf,
        #[arg(long, default_value = "/clean")]
        clean: PathBuf,
        /// Remove one object found to be a true positive (12.3).
        #[arg(long, value_parser = id)]
        remove: Option<Id>,
    },
    /// Fetch the signature tarball at a pinned commit.
    SigsFetch {
        #[arg(long, value_parser = commit)]
        commit: Commit,
        #[arg(long, default_value = "/sigs")]
        sigs: PathBuf,
    },
    /// Probe the egress filter: every `--deny` target must be dropped, every `--allow` target must connect.
    ProbeEgress {
        #[arg(long)]
        deny: String,
        #[arg(long)]
        allow: String,
        #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u64).range(1..=60))]
        timeout_secs: u64,
    },
}

fn label(s: &str) -> Result<Label, String> {
    Label::new(s).map_err(|e| e.to_string())
}
fn commit(s: &str) -> Result<Commit, String> {
    Commit::new(s).map_err(|e| e.to_string())
}
fn id(s: &str) -> Result<Id, String> {
    Id::new(s).map_err(|e| e.to_string())
}

fn say(line: &str) {
    let _ = writeln!(std::io::stdout(), "{line}");
}

/// A run failure: the status line to print and the exit code.
struct Fail(String, u8);

impl<E: std::fmt::Display> From<E> for Fail {
    fn from(e: E) -> Self {
        Self(format!("error={e}"), 1)
    }
}

fn runtime() -> Result<tokio::runtime::Runtime, Fail> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(Fail::from)
}

fn with_meta_log<T>(meta: &Meta, f: impl FnOnce() -> Result<T, Fail>) -> Result<T, Fail> {
    let file = open_log(meta.root(), &Date::from_unix(SystemClock.now_unix()))?;
    let sub = subscriber(SharedWriter(Arc::new(Mutex::new(file))));
    tracing::subscriber::with_default(sub, f)
}

fn with_stderr_log<T>(f: impl FnOnce() -> Result<T, Fail>) -> Result<T, Fail> {
    let sub = subscriber(SharedWriter(Arc::new(Mutex::new(std::io::stderr()))));
    tracing::subscriber::with_default(sub, f)
}

#[allow(clippy::too_many_arguments)]
fn cmd_fetch(
    source: Source,
    snapshot: Option<&Label>,
    meta: &Meta,
    corpus: PathBuf,
    base: Option<&Label>,
    commit: Option<&Commit>,
    mb_cfg: &MbConfig,
    dry_key: bool,
) -> Result<(), Fail> {
    let source_label = label(match source {
        Source::Mb => "mb",
        Source::Os => "os",
    })
    .map_err(|e| Fail(e, 2))?;
    if dry_key {
        // The dry-key test reads the frame through the real remote path and makes no request.
        let format = meta
            .sources()
            .ok()
            .and_then(|s| s.get("mb").map(|e| KeyFormat::for_source(Some(e))));
        let key = read_key_from_stdin(&format.unwrap_or_default()).map_err(|e| Fail(e.to_string(), 3))?;
        say(&format!("key_length={}", key.len()));
        say("key_format_ok=yes");
        return Ok(());
    }
    let snapshot = snapshot.ok_or_else(|| Fail("error=snapshot_required".to_owned(), 2))?;
    if meta.is_sealed(snapshot) {
        return Err(Fail("error=snapshot_sealed".to_owned(), 1));
    }
    let sources = meta.sources()?;
    let entry = terms::entry(&sources, source_label.as_str())?;
    let terms = terms::effective_terms(entry)?;
    let key = if source == Source::Mb {
        Some(read_key_from_stdin(&KeyFormat::for_source(Some(entry))).map_err(|e| Fail(e.to_string(), 3))?)
    } else {
        None
    };
    let redactor = Redactor::new(key.as_ref().map(AuthKey::bytes));
    let known: Vec<String> = match base {
        Some(b) => meta
            .sealed_records(b)?
            .iter()
            .flat_map(|r| r.deliveries.iter().map(|d| d.source_ref.to_string()))
            .collect(),
        None => Vec::new(),
    };
    let http = ReqwestHttp::new(true)?;
    let store = ObjectStore::new(corpus);
    let mut state: FetchState = meta.load_state(&source_label, snapshot)?;
    let rt = runtime()?;
    let time = Clocked;
    match (source, key) {
        (Source::Mb, Some(key)) => rt.block_on(async {
            let mut fails = FailStats::default();
            let result = async {
                if state.selection.is_empty() {
                    let cands = mb::collect_metadata(&http, mb_cfg, &key, &redactor, &mut fails).await?;
                    let mut sel = mb::select(cands, mb_cfg, time.now_unix());
                    sel.retain(|s| !known.contains(&s.source_ref));
                    state.selection = sel;
                    meta.save_state(&state)?;
                }
                Ok::<Outcome, Fail>(
                    mb::download(
                        &http, &key, &store, meta, &mut state, &terms, mb_cfg, &time, &redactor, &mut fails,
                    )
                    .await?,
                )
            }
            .await;
            // The counts are printed whether the run passed or stopped, so a stop names its cause; a stopped run
            // reports `outcome=stopped`, which fetch.sh never reads as a pass. The refusals and exhausted samples
            // recorded in the state, earlier runs included, are counted under `phase=recorded`.
            fails.note_recorded(&state.errors);
            for line in fails.lines() {
                say(&line);
            }
            let today = Date::from_unix(time.now_unix());
            say(&format!(
                "selected={} stored={} refused={} requests_today={} outcome={}",
                state.selection.len(),
                state.records.len(),
                state.errors.len(),
                state.requests_on(&today),
                match &result {
                    Ok(Outcome::Complete) => "complete",
                    Ok(Outcome::DailyCap) => "daily_cap",
                    Err(_) => "stopped",
                }
            ));
            result.map(|_| ())
        }),
        (Source::Os, None) => rt.block_on(async {
            let commit = commit.ok_or_else(|| Fail("error=commit_required".to_owned(), 2))?;
            let cfg = OsConfig {
                max_objects: mb_cfg.max_objects,
                ..OsConfig::default()
            };
            if state.selection.is_empty() {
                let mut sel = os::list(&http, &cfg, commit).await?;
                sel.retain(|s| !known.iter().any(|k| k.ends_with(&s.source_ref)));
                state.selection = sel;
                meta.save_state(&state)?;
            }
            os::download(&http, &store, meta, &mut state, &terms, commit, &cfg, &time, &redactor).await?;
            say(&format!(
                "selected={} stored={} refused={} outcome=complete",
                state.selection.len(),
                state.records.len(),
                state.errors.len()
            ));
            Ok::<(), Fail>(())
        }),
        _ => Err(Fail("error=key_required".to_owned(), 3)),
    }
}

/// The system clock with the tokio sleeper.
struct Clocked;

impl Clock for Clocked {
    fn now_unix(&self) -> i64 {
        SystemClock.now_unix()
    }
}

impl detection_bench_fetch::env::Sleeper for Clocked {
    async fn sleep(&self, d: Duration) {
        detection_bench_fetch::env::Sleeper::sleep(&TokioSleeper, d).await;
    }
}

fn cmd_seal(
    meta: &Meta,
    snapshot: &Label,
    base: Option<&Label>,
    clean: Option<&Path>,
    fat_images: &[String],
) -> Result<(), Fail> {
    let mut states = meta.states_of(snapshot)?;
    match (clean, fat_images.is_empty()) {
        (Some(c), false) => {
            let st = detection_bench_fetch::fat::fat_state(c, snapshot, fat_images, &meta.sources()?)?;
            say(&format!("fat_images={}", st.records.len()));
            states.push(st);
        }
        (None, true) => {}
        _ => return Err(Fail("error=clean_and_fat_image_go_together".to_owned(), 2)),
    }
    if let Some(b) = base {
        let mut records = meta.sealed_records(b)?;
        let resolved = meta.apply_resolved(&mut records)?;
        say(&format!("base_records={} resolved={resolved}", records.len()));
        states.push(FetchState {
            source: "base".to_owned(),
            snapshot: snapshot.to_string(),
            records,
            complete: true,
            ..FetchState::default()
        });
    }
    let (n, sealed) = meta.seal_snapshot(snapshot, &states)?;
    say(&format!("records={n} sealed={sealed}"));
    Ok(())
}

fn cmd_clean(
    meta: &Meta,
    clean_root: PathBuf,
    pins: &Label,
    snapshot: &Label,
    remove: Option<&Id>,
) -> Result<(), Fail> {
    let store = ObjectStore::new(clean_root);
    let source = label("clean").map_err(|e| Fail(e, 2))?;
    let mut state = meta.load_state(&source, snapshot)?;
    if let Some(id) = remove {
        let removed = clean::remove(&store, meta, &mut state, id)?;
        say(&format!("removed={}", if removed { "yes" } else { "no" }));
        return Ok(());
    }
    let text = String::from_utf8(meta.inbox_file(pins.as_str(), "toml")?).map_err(Fail::from)?;
    let pins = PinsFile::parse(&text)?;
    let sources = meta.sources()?;
    let http = ReqwestHttp::new(true)?;
    let out = runtime()?.block_on(clean::run(
        &http,
        &store,
        meta,
        &mut state,
        &pins,
        &sources,
        &CleanConfig::default(),
        &Clocked,
        &Redactor::default(),
    ))?;
    say(&format!(
        "pinned={} stored={} refused={} outcome={}",
        pins.objects.len(),
        state.records.len(),
        state.errors.len(),
        if out == CleanOutcome::Complete {
            "complete"
        } else {
            "budget_exceeded"
        }
    ));
    if out == CleanOutcome::BudgetExceeded {
        return Err(Fail("error=budget_exceeded".to_owned(), 5));
    }
    Ok(())
}

/// The start-up self-check (design 9.4, Amendment H1-A2, A2.2.6): it runs
/// before the command reads any input, prints its lines, and aborts the
/// command unless every line has its required value.
fn selfcheck() -> Result<(), Fail> {
    let r = detection_bench_selfcheck::run();
    for l in &r.lines {
        say(l);
    }
    for f in &r.failures {
        say(&format!("selfcheck_failure={f}"));
    }
    if r.passed() {
        say("selfcheck=pass");
        Ok(())
    } else {
        Err(Fail("selfcheck=fail".to_owned(), 1))
    }
}

fn run(cli: Cli) -> Result<(), Fail> {
    // Every mode runs in a `default` container, `seal` too (in the
    // `clean-fetch` step).
    selfcheck()?;
    match cli.cmd {
        Cmd::Fetch {
            source,
            snapshot,
            meta,
            corpus,
            base,
            commit,
            daily_cap,
            per_type_limit,
            max_objects,
            dry_key,
        } => {
            let meta = Meta::new(meta);
            let cfg = MbConfig {
                daily_cap,
                per_type_limit,
                max_objects,
                ..MbConfig::default()
            };
            if dry_key {
                return cmd_fetch(
                    source,
                    snapshot.as_ref(),
                    &meta,
                    corpus,
                    base.as_ref(),
                    commit.as_ref(),
                    &cfg,
                    true,
                );
            }
            with_meta_log(&meta, || {
                cmd_fetch(
                    source,
                    snapshot.as_ref(),
                    &meta,
                    corpus,
                    base.as_ref(),
                    commit.as_ref(),
                    &cfg,
                    false,
                )
            })
        }
        Cmd::Seal {
            snapshot,
            meta,
            base,
            clean,
            fat_images,
        } => {
            let meta = Meta::new(meta);
            with_meta_log(&meta, || {
                cmd_seal(&meta, &snapshot, base.as_ref(), clean.as_deref(), &fat_images)
            })
        }
        Cmd::CleanFetch {
            pins,
            snapshot,
            meta,
            clean,
            remove,
        } => {
            let meta = Meta::new(meta);
            with_meta_log(&meta, || cmd_clean(&meta, clean, &pins, &snapshot, remove.as_ref()))
        }
        Cmd::SigsFetch { commit, sigs } => with_stderr_log(|| {
            let http = ReqwestHttp::new(true)?;
            let sha = runtime()?.block_on(sigs::fetch(
                &http,
                "https://codeload.github.com",
                &commit,
                &sigs,
                &Redactor::default(),
            ))?;
            say(&format!("commit={commit} tarball_sha256={sha}"));
            Ok(())
        }),
        Cmd::ProbeEgress {
            deny,
            allow,
            timeout_secs,
        } => {
            let deny = egress::parse_targets(&deny, true).ok_or_else(|| Fail("error=deny_targets".to_owned(), 2))?;
            let allow =
                egress::parse_targets(&allow, false).ok_or_else(|| Fail("error=allow_targets".to_owned(), 2))?;
            let (lines, pass) = egress::probe(&deny, &allow, Duration::from_secs(timeout_secs));
            for l in &lines {
                say(l);
            }
            if pass {
                Ok(())
            } else {
                Err(Fail("error=egress_not_blocked".to_owned(), 1))
            }
        }
    }
}

fn main() -> ExitCode {
    // No other process of the same UID may open this process's `/proc/<pid>/fd` (audit MF3).
    if detection_bench_selfcheck::set_not_dumpable().is_err() {
        say("error=set_not_dumpable");
        return ExitCode::from(2);
    }
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Fail(line, code)) => {
            say(&line);
            ExitCode::from(code)
        }
    }
}
