//! `clean-fetch` (design 5.2, 16.1, 16.2, M11): pinned clean objects.
//!
//! Each object is at least 30 days old, checked against the OSV malicious-package entries and, for Hugging Face
//! files, the hub's scan status, then fetched whole or as pinned ranges, within the `model-clean` budget.
//!
//! Pins come from a validated `prx-clean-pins/1` file in the meta inbox (`inbox/<name>.toml`).

use detection_bench_schema::canonical::sha256_hex;
use detection_bench_schema::enums::{CorpusKind, Platform};
use detection_bench_schema::forms::{Commit, Date, Id, Label, Lineage, Timestamp};
use detection_bench_schema::manifest::{Delivery, ManifestRecord, SCHEMA as MANIFEST_SCHEMA, Terms};
use detection_bench_schema::sources::SourcesFile;
use serde::Deserialize;

use crate::env::{Clock, Sleeper};
use crate::http::{Http, HttpError};
use crate::partial::{PartialConfig, PartialFormat, Pieces, Plan, merge, plan};
use crate::redact::Redactor;
use crate::store::{FetchErrorRecord, FetchState, Meta, ObjectStore};
use crate::terms;

/// The schema string of a pins file.
pub const PINS_SCHEMA: &str = "prx-clean-pins/1";

/// The default `model-clean` storage budget (16.1): 120 GiB.
pub const DEFAULT_MODEL_BUDGET: u64 = 120 << 30;

/// The minimum age of a pinned release (5.2).
pub const MIN_AGE_DAYS: i64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PinKind {
    Clean,
    ModelClean,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinRange {
    pub offset: u64,
    pub length: u64,
    pub sha256: Id,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HfPin {
    pub repo: String,
    pub revision: Commit,
    pub file: String,
}

/// One pinned object.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub source: Label,
    pub kind: PinKind,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub ecosystem: Option<String>,
    pub url: String,
    pub sha256: Id,
    pub size: u64,
    pub released: Date,
    pub platform: Platform,
    /// Counts toward a bucket's "full" quota: fetched whole up to 2 GiB.
    #[serde(default)]
    pub full: bool,
    #[serde(default)]
    pub format: Option<PartialFormat>,
    #[serde(default, rename = "range")]
    pub ranges: Vec<PinRange>,
    #[serde(default)]
    pub hf: Option<HfPin>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exclude {
    pub name: String,
    pub reason: String,
}

/// A whole pins file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinsFile {
    pub schema: String,
    #[serde(default)]
    pub model_budget_bytes: Option<u64>,
    #[serde(default, rename = "exclude")]
    pub excludes: Vec<Exclude>,
    #[serde(default, rename = "object")]
    pub objects: Vec<Pin>,
}

fn plain(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_graphic())
}

impl PinsFile {
    /// Parses and validates a pins file.
    pub fn parse(text: &str) -> Result<Self, CleanError> {
        let f: Self = toml::from_str(text).map_err(|_| CleanError::Pins("toml"))?;
        if f.schema != PINS_SCHEMA {
            return Err(CleanError::Pins("schema"));
        }
        for p in &f.objects {
            let names_ok =
                plain(&p.name, 214) && plain(&p.version, 128) && p.ecosystem.as_deref().is_none_or(|e| plain(e, 32));
            if !names_ok || !p.url.starts_with("https://") || !plain(&p.url, 2048) {
                return Err(CleanError::Pins("name, version, ecosystem or url"));
            }
            if p.hf
                .as_ref()
                .is_some_and(|h| !plain(&h.repo, 128) || !plain(&h.file, 512))
            {
                return Err(CleanError::Pins("hf"));
            }
            if p.excluded_by(&f.excludes) {
                return Err(CleanError::Pins("an excluded package is pinned"));
            }
        }
        if f.excludes
            .iter()
            .any(|e| !plain(&e.name, 214) || e.reason.trim().is_empty())
        {
            return Err(CleanError::Pins("exclude entries need a name and a reason"));
        }
        Ok(f)
    }
}

impl Pin {
    fn excluded_by(&self, excludes: &[Exclude]) -> bool {
        excludes.iter().any(|e| e.name == self.name)
    }

    fn source_ref(&self) -> Result<Lineage, CleanError> {
        Lineage::encode(format!("{}:{}@{}#{}", self.source, self.name, self.version, self.sha256).as_bytes())
            .map_err(|_| CleanError::Pins("source_ref"))
    }
}

/// Why a clean fetch stopped.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CleanError {
    #[error("pins_invalid: {0}")]
    Pins(&'static str),
    #[error("{0}")]
    Terms(#[from] terms::TermsError),
    #[error("store: {0}")]
    Store(String),
}

/// How a clean fetch ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanOutcome {
    Complete,
    /// The next `model-clean` object would pass the budget; nothing past it was written.
    BudgetExceeded,
}

/// Endpoints and limits, replaced in tests.
#[derive(Debug, Clone)]
pub struct CleanConfig {
    pub osv: String,
    pub hf_api: String,
    pub partial: PartialConfig,
}

impl Default for CleanConfig {
    fn default() -> Self {
        Self {
            osv: "https://api.osv.dev/v1/query".to_owned(),
            hf_api: "https://huggingface.co".to_owned(),
            partial: PartialConfig::default(),
        }
    }
}

/// The bytes a record occupies on disk: the whole size, or the sum of its ranges.
fn stored_bytes(r: &ManifestRecord) -> u64 {
    if r.partial {
        r.ranges.iter().map(|x| x[1]).sum()
    } else {
        r.size.unwrap_or(0)
    }
}

#[derive(Deserialize)]
struct OsvResponse {
    #[serde(default)]
    vulns: Vec<OsvVuln>,
}

#[derive(Deserialize)]
struct OsvVuln {
    id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HfStatus {
    security_repo_status: Option<HfRepoStatus>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HfRepoStatus {
    #[serde(default)]
    scans_done: bool,
    #[serde(default)]
    files_with_issues: Vec<HfFileIssue>,
}

#[derive(Deserialize)]
struct HfFileIssue {
    path: String,
}

/// The OSV check: refuses a package with a `MAL-*` entry, and refuses when the check cannot be made.
async fn osv_check<H: Http>(http: &H, cfg: &CleanConfig, pin: &Pin) -> Option<&'static str> {
    let eco = pin.ecosystem.as_deref()?;
    let body = serde_json::json!({"version": pin.version, "package": {"name": pin.name, "ecosystem": eco}});
    let Ok(resp) = http.post_json(&cfg.osv, &body, 16 << 20).await else {
        return Some("osv_unavailable");
    };
    if resp.status != 200 {
        return Some("osv_unavailable");
    }
    match serde_json::from_slice::<OsvResponse>(&resp.body) {
        Ok(r) if r.vulns.iter().any(|v| v.id.starts_with("MAL-")) => Some("osv_malicious"),
        Ok(_) => None,
        Err(_) => Some("osv_unavailable"),
    }
}

/// The hub check for Hugging Face files: scans done, and the pinned file not listed with issues.
async fn hub_check<H: Http>(http: &H, cfg: &CleanConfig, pin: &Pin) -> Option<&'static str> {
    let hf = pin.hf.as_ref()?;
    let url = format!(
        "{}/api/models/{}/revision/{}?securityStatus=1",
        cfg.hf_api, hf.repo, hf.revision
    );
    let Ok(resp) = http.get(&url, None, 16 << 20).await else {
        return Some("hub_unavailable");
    };
    if resp.status != 200 {
        return Some("hub_unavailable");
    }
    match serde_json::from_slice::<HfStatus>(&resp.body) {
        Ok(HfStatus {
            security_repo_status: Some(s),
        }) if !s.scans_done => Some("hub_unscanned"),
        Ok(HfStatus {
            security_repo_status: Some(s),
        }) if s.files_with_issues.iter().any(|f| f.path == hf.file) => Some("hub_flagged"),
        Ok(HfStatus {
            security_repo_status: Some(_),
        }) => None,
        _ => Some("hub_unscanned"),
    }
}

/// Fetches the pinned ranges of a partial object and checks them against the pin.
async fn fetch_partial<H: Http>(
    http: &H,
    cfg: &CleanConfig,
    pin: &Pin,
    format: PartialFormat,
) -> Result<(Vec<(u64, u64)>, Vec<(u64, Vec<u8>)>), &'static str> {
    let mut pieces = Pieces::new(pin.size);
    for _ in 0..16 {
        match plan(format, &pieces, &cfg.partial).map_err(|_| "format")? {
            Plan::Need(ranges) => {
                for (off, len) in ranges {
                    let resp = http.get(&pin.url, Some((off, len)), len).await.map_err(|e| match e {
                        HttpError::TooLarge(_) => "range_too_large",
                        HttpError::Transport(_) => "transport",
                    })?;
                    if resp.status != 206 || resp.body.len() as u64 != len {
                        return Err("range_refused");
                    }
                    pieces.add(off, resp.body);
                }
            }
            Plan::Done(ranges) => {
                let pinned: Vec<(u64, u64)> = pin.ranges.iter().map(|r| (r.offset, r.length)).collect();
                if merge(pinned.clone()) != pinned || pinned != ranges {
                    return Err("pin_mismatch");
                }
                let mut out = Vec::with_capacity(ranges.len());
                for (r, p) in ranges.iter().zip(&pin.ranges) {
                    let bytes = pieces.get(r.0, r.1).ok_or("pin_mismatch")?;
                    if sha256_hex(bytes) != p.sha256.as_str() {
                        return Err("pin_mismatch");
                    }
                    out.push((r.0, bytes.to_vec()));
                }
                return Ok((ranges, out));
            }
        }
    }
    Err("format")
}

/// Runs `clean-fetch` over `pins` into `state`.
#[allow(clippy::too_many_arguments)]
pub async fn run<H: Http, T: Clock + Sleeper>(
    http: &H,
    store: &ObjectStore,
    meta: &Meta,
    state: &mut FetchState,
    pins: &PinsFile,
    sources: &SourcesFile,
    cfg: &CleanConfig,
    time: &T,
    redactor: &Redactor,
) -> Result<CleanOutcome, CleanError> {
    let budget = pins.model_budget_bytes.unwrap_or(DEFAULT_MODEL_BUDGET);
    let mut used: u64 = state
        .records
        .iter()
        .filter(|r| r.corpus_kind == CorpusKind::ModelClean)
        .map(stored_bytes)
        .sum();
    // Full files above the whole-file limit count against the budget first, smallest first (16.1).
    let big_full = |p: &Pin| p.kind == PinKind::ModelClean && p.full && p.size > cfg.partial.whole_max;
    let mut order: Vec<&Pin> = pins.objects.iter().filter(|p| big_full(p)).collect();
    order.sort_by_key(|p| p.size);
    order.extend(pins.objects.iter().filter(|p| !big_full(p)));
    let save = |st: &FetchState| meta.save_state(st).map_err(|e| CleanError::Store(e.to_string()));
    let today = Date::from_unix(time.now_unix());
    for pin in order {
        let sref = pin.source_ref()?;
        if state.is_done(sref.as_str()) {
            continue;
        }
        let entry = terms::entry(sources, pin.source.as_str())?;
        let terms: Terms = terms::effective_terms(entry)?;
        let refused = if today.days_since_epoch() - pin.released.days_since_epoch() < MIN_AGE_DAYS {
            Some("too_young")
        } else if let Some(r) = osv_check(http, cfg, pin).await {
            Some(r)
        } else {
            hub_check(http, cfg, pin).await
        };
        let whole = pin.size <= cfg.partial.whole_max || (pin.full && pin.size <= cfg.partial.full_max);
        let planned = if whole {
            pin.size
        } else {
            pin.ranges.iter().map(|r| r.length).sum()
        };
        if refused.is_none() && pin.kind == PinKind::ModelClean && used.saturating_add(planned) > budget {
            save(state)?;
            return Ok(CleanOutcome::BudgetExceeded);
        }
        let outcome: Result<Vec<(u64, u64)>, &'static str> = match refused {
            Some(r) => Err(r),
            None if whole => fetch_whole(http, store, pin, redactor).await.map(|()| Vec::new()),
            None => match pin.format {
                None => Err("partial_format_missing"),
                Some(f) => match fetch_partial(http, cfg, pin, f).await {
                    Err(r) => Err(r),
                    Ok((ranges, pieces)) => {
                        store
                            .put_sparse(&pin.sha256, pin.size, &pieces)
                            .map_err(|e| CleanError::Store(e.to_string()))?;
                        Ok(ranges)
                    }
                },
            },
        };
        match outcome {
            Ok(ranges) => {
                let rec = clean_record(pin, &ranges, sref.clone(), terms, time.now_unix());
                if pin.kind == PinKind::ModelClean {
                    used += stored_bytes(&rec);
                }
                state.records.push(rec);
            }
            Err(reason) => {
                tracing::info!(source = %pin.source, reason, "clean object refused");
                state.errors.push(FetchErrorRecord {
                    source_ref: sref.to_string(),
                    reason: reason.to_owned(),
                });
            }
        }
        state.done.push(sref.to_string());
        save(state)?;
    }
    state.complete = true;
    save(state)?;
    Ok(CleanOutcome::Complete)
}

async fn fetch_whole<H: Http>(
    http: &H,
    store: &ObjectStore,
    pin: &Pin,
    redactor: &Redactor,
) -> Result<(), &'static str> {
    let resp = http.get(&pin.url, None, pin.size).await.map_err(|e| {
        tracing::warn!(url = %redactor.url(&pin.url), error = %redactor.text(&e.to_string()), "clean fetch failed");
        match e {
            HttpError::TooLarge(_) => "pin_mismatch",
            HttpError::Transport(_) => "transport",
        }
    })?;
    if resp.status != 200 {
        return Err("http_status");
    }
    if resp.body.len() as u64 != pin.size || sha256_hex(&resp.body) != pin.sha256.as_str() {
        return Err("pin_mismatch");
    }
    store.put(&resp.body, false).map_err(|_| "store")?;
    Ok(())
}

fn clean_record(pin: &Pin, ranges: &[(u64, u64)], source_ref: Lineage, terms: Terms, now: i64) -> ManifestRecord {
    let kind = match pin.kind {
        PinKind::Clean => CorpusKind::Clean,
        PinKind::ModelClean => CorpusKind::ModelClean,
    };
    ManifestRecord {
        schema: MANIFEST_SCHEMA.to_owned(),
        object_sha256: Some(pin.sha256.clone()),
        deliveries: vec![Delivery {
            delivered_sha256: pin.sha256.clone(),
            delivered_path: Delivery::path_for(&pin.sha256, false),
            member: None,
            source: pin.source.clone(),
            source_ref,
            fetched_at: Timestamp::from_unix(now),
            terms,
        }],
        first_seen: None,
        source_signature: None,
        source_tags: Vec::new(),
        source_file_type: None,
        family: Label::from_source("clean"),
        platform: pin.platform,
        corpus_kind: kind,
        size: Some(pin.size),
        partial: !ranges.is_empty(),
        ranges: ranges.iter().copied().map(<[u64; 2]>::from).collect(),
    }
}

/// `clean-fetch --remove <sha256>` (12.3): deletes the object and drops its records from the state.
pub fn remove(store: &ObjectStore, meta: &Meta, state: &mut FetchState, id: &Id) -> Result<bool, CleanError> {
    let removed = store.remove(id).map_err(|e| CleanError::Store(e.to_string()))?;
    let before = state.records.len();
    state.records.retain(|r| r.object_sha256.as_ref() != Some(id));
    meta.save_state(state).map_err(|e| CleanError::Store(e.to_string()))?;
    Ok(removed || state.records.len() != before)
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation, clippy::format_collect)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use parking_lot::Mutex;

    use super::*;
    use crate::env::fake::FakeTime;
    use crate::http::HttpResponse;
    use crate::keyfmt::AuthKey;
    use crate::mb::tests::rt;
    use crate::partial::tests::{gguf, safetensors};
    use crate::terms::tests::sources_toml;

    /// Serves files by URL, with byte ranges, and a fixed OSV answer.
    #[derive(Clone, Default)]
    struct FileHttp {
        files: BTreeMap<String, Vec<u8>>,
        osv: Vec<u8>,
        requests: Arc<Mutex<Vec<String>>>,
    }

    impl FileHttp {
        fn serve(&self, url: &str, range: Option<(u64, u64)>) -> Result<HttpResponse, HttpError> {
            self.requests.lock().push(format!("GET {url} {range:?}"));
            let f = self
                .files
                .get(url)
                .ok_or_else(|| HttpError::Transport("404".to_owned()))?;
            Ok(match range {
                None => HttpResponse {
                    status: 200,
                    content_type: None,
                    body: f.clone(),
                },
                Some((o, l)) => HttpResponse {
                    status: 206,
                    content_type: None,
                    body: f.get(o as usize..(o + l) as usize).unwrap_or(&[]).to_vec(),
                },
            })
        }
    }

    impl Http for FileHttp {
        fn post_form(
            &self,
            _: &str,
            _: &[(&str, &str)],
            _: Option<&AuthKey>,
            _: u64,
        ) -> impl std::future::Future<Output = Result<HttpResponse, HttpError>> {
            std::future::ready(Err(HttpError::Transport("unused".to_owned())))
        }
        fn get(
            &self,
            url: &str,
            range: Option<(u64, u64)>,
            _cap: u64,
        ) -> impl std::future::Future<Output = Result<HttpResponse, HttpError>> {
            std::future::ready(self.serve(url, range))
        }
        fn post_json(
            &self,
            url: &str,
            body: &serde_json::Value,
            _: u64,
        ) -> impl std::future::Future<Output = Result<HttpResponse, HttpError>> {
            self.requests.lock().push(format!("JSON {url} {body}"));
            std::future::ready(Ok(HttpResponse {
                status: 200,
                content_type: None,
                body: self.osv.clone(),
            }))
        }
    }

    const NOW: i64 = 1_796_731_200; // 2026-12-08

    fn small() -> CleanConfig {
        CleanConfig {
            partial: PartialConfig {
                head: 1024,
                tail: 512,
                whole_max: 4096,
                full_max: 8192,
                header_cap: 1 << 20,
            },
            ..CleanConfig::default()
        }
    }

    fn pin_toml(name: &str, kind: &str, url: &str, file: &[u8], released: &str, extra: &str) -> String {
        format!(
            "[[object]]\nsource = \"pypi\"\nkind = \"{kind}\"\nname = \"{name}\"\nversion = \"1.0\"\nurl = \"{url}\"\n\
             sha256 = \"{}\"\nsize = {}\nreleased = \"{released}\"\nplatform = \"any\"\n{extra}\n",
            sha256_hex(file),
            file.len()
        )
    }

    fn ranges_toml(file: &[u8], ranges: &[(u64, u64)]) -> String {
        ranges
            .iter()
            .map(|(o, l)| {
                let sha = sha256_hex(file.get(*o as usize..(*o + *l) as usize).unwrap());
                format!("[[object.range]]\noffset = {o}\nlength = {l}\nsha256 = \"{sha}\"\n")
            })
            .collect()
    }

    struct Run {
        dir: tempfile::TempDir,
        state: FetchState,
        out: Result<CleanOutcome, CleanError>,
    }

    fn run_pins(http: &FileHttp, pins: &str) -> Run {
        let dir = tempfile::tempdir().unwrap();
        let store = ObjectStore::new(dir.path().join("clean"));
        let meta = Meta::new(dir.path().join("meta"));
        let pins = PinsFile::parse(&format!("schema = \"prx-clean-pins/1\"\n{pins}")).unwrap();
        let sources = SourcesFile::parse(&sources_toml("")).unwrap();
        let mut state = FetchState {
            source: "clean".into(),
            snapshot: "clean-20261208".into(),
            ..FetchState::default()
        };
        let time = FakeTime::at(NOW);
        let out = rt().block_on(run(
            http,
            &store,
            &meta,
            &mut state,
            &pins,
            &sources,
            &small(),
            &time,
            &Redactor::default(),
        ));
        Run { dir, state, out }
    }

    fn objects_dir_empty(r: &Run) -> bool {
        let p = r.dir.path().join("clean/objects");
        !p.exists() || walk_count(&p) == 0
    }

    fn walk_count(p: &std::path::Path) -> usize {
        std::fs::read_dir(p).map_or(0, |d| {
            d.flatten()
                .map(|e| if e.path().is_dir() { walk_count(&e.path()) } else { 1 })
                .sum()
        })
    }

    #[test]
    fn clean_fetch_rejects_too_young() {
        let file = b"wheel bytes".to_vec();
        let http = FileHttp {
            files: BTreeMap::from([("https://h/w".to_owned(), file.clone())]),
            ..FileHttp::default()
        };
        let r = run_pins(
            &http,
            &pin_toml(
                "young",
                "clean",
                "https://h/w",
                &file,
                "2026-11-20",
                "ecosystem = \"PyPI\"",
            ),
        );
        assert_eq!(r.out, Ok(CleanOutcome::Complete));
        assert_eq!(r.state.errors.first().map(|e| e.reason.as_str()), Some("too_young"));
        assert_eq!(r.state.records.len(), 0);
        assert!(
            http.requests.lock().is_empty(),
            "nothing is requested for a release younger than 30 days"
        );
        // 30 days old is accepted.
        let r = run_pins(
            &http,
            &pin_toml("aged", "clean", "https://h/w", &file, "2026-11-08", ""),
        );
        assert_eq!(r.state.records.len(), 1);
    }

    #[test]
    fn clean_fetch_rejects_pin_mismatch() {
        let file = b"the pinned bytes".to_vec();
        let served = b"the served bytes".to_vec();
        let http = FileHttp {
            files: BTreeMap::from([("https://h/w".to_owned(), served)]),
            ..FileHttp::default()
        };
        let r = run_pins(&http, &pin_toml("p", "clean", "https://h/w", &file, "2026-01-01", ""));
        assert_eq!(r.state.errors.first().map(|e| e.reason.as_str()), Some("pin_mismatch"));
        assert!(objects_dir_empty(&r));
        // A partial file whose range hash differs from the pin is refused too.
        let st = safetensors(16 * 1024, 3000);
        let mut pins_for = st.clone();
        *pins_for.get_mut(100).unwrap() ^= 1;
        let http = FileHttp {
            files: BTreeMap::from([("https://h/m".to_owned(), st.clone())]),
            ..FileHttp::default()
        };
        let extra = format!(
            "format = \"safetensors\"\n{}",
            ranges_toml(&pins_for, &[(0, 3008), (16 * 1024 - 512, 512)])
        );
        let r = run_pins(
            &http,
            &pin_toml("m", "model-clean", "https://h/m", &st, "2026-01-01", &extra),
        );
        assert_eq!(r.state.errors.first().map(|e| e.reason.as_str()), Some("pin_mismatch"));
        assert!(objects_dir_empty(&r));
        // So is an OSV MAL entry, before any download.
        let file = b"pkg".to_vec();
        let http = FileHttp {
            files: BTreeMap::from([("https://h/w".to_owned(), file.clone())]),
            osv: br#"{"vulns":[{"id":"GHSA-x"},{"id":"MAL-2026-1"}]}"#.to_vec(),
            ..FileHttp::default()
        };
        let r = run_pins(
            &http,
            &pin_toml(
                "evil",
                "clean",
                "https://h/w",
                &file,
                "2026-01-01",
                "ecosystem = \"PyPI\"",
            ),
        );
        assert_eq!(r.state.errors.first().map(|e| e.reason.as_str()), Some("osv_malicious"));
        assert!(!http.requests.lock().iter().any(|q| q.starts_with("GET")));
    }

    #[test]
    fn clean_fetch_partial_records_ranges_and_non_tensor_part() {
        let size = 16 * 1024;
        let st = safetensors(size, 3000);
        let (g, data_off) = gguf(20_000, 5000);
        let st_ranges = [(0, 3008), (size as u64 - 512, 512)];
        let g_ranges = [(0, data_off), (20_000 - 512, 512)];
        let http = FileHttp {
            files: BTreeMap::from([
                ("https://h/st".to_owned(), st.clone()),
                ("https://h/g".to_owned(), g.clone()),
            ]),
            ..FileHttp::default()
        };
        let pins = format!(
            "{}{}",
            pin_toml(
                "st",
                "model-clean",
                "https://h/st",
                &st,
                "2026-01-01",
                &format!("format = \"safetensors\"\n{}", ranges_toml(&st, &st_ranges))
            ),
            pin_toml(
                "g",
                "model-clean",
                "https://h/g",
                &g,
                "2026-01-01",
                &format!("format = \"gguf\"\n{}", ranges_toml(&g, &g_ranges))
            ),
        );
        let r = run_pins(&http, &pins);
        assert_eq!(r.out, Ok(CleanOutcome::Complete));
        assert!(r.state.errors.is_empty(), "{:?}", r.state.errors);
        let rec = r.state.records.first().unwrap();
        assert!(rec.partial);
        assert_eq!(rec.size, Some(size as u64));
        assert_eq!(rec.ranges, vec![[0, 3008], [size as u64 - 512, 512]]);
        assert_eq!(rec.corpus_kind, CorpusKind::ModelClean);
        // The non-tensor part beyond the head (the 3 000-byte header) is held; the gap is a hole of zeros.
        let st_id = Id::new(sha256_hex(&st)).unwrap();
        let stored = std::fs::read(r.dir.path().join("clean").join(Delivery::path_for(&st_id, false))).unwrap();
        assert_eq!(stored.len(), size);
        assert_eq!(stored.get(..3008), st.get(..3008));
        assert!(stored.get(3008..size - 512).unwrap().iter().all(|&b| b == 0));
        assert_eq!(stored.get(size - 512..), st.get(size - 512..));
        let grec = r.state.records.get(1).unwrap();
        assert_eq!(grec.ranges, vec![[0, data_off], [20_000 - 512, 512]]);
        assert!(
            data_off > 1024,
            "the GGUF header extends past the head, so the planner had to read more"
        );
    }

    #[test]
    fn clean_fetch_stops_at_model_budget() {
        let a = vec![1u8; 3000];
        let b = vec![2u8; 3000];
        let c = vec![3u8; 3000];
        let http = FileHttp {
            files: BTreeMap::from([
                ("https://h/a".to_owned(), a.clone()),
                ("https://h/b".to_owned(), b.clone()),
                ("https://h/c".to_owned(), c.clone()),
            ]),
            ..FileHttp::default()
        };
        let pins = format!(
            "model_budget_bytes = 5000\n{}{}{}",
            pin_toml("c", "clean", "https://h/c", &c, "2026-01-01", ""),
            pin_toml("a", "model-clean", "https://h/a", &a, "2026-01-01", ""),
            pin_toml("b", "model-clean", "https://h/b", &b, "2026-01-01", ""),
        );
        let r = run_pins(&http, &pins);
        assert_eq!(r.out, Ok(CleanOutcome::BudgetExceeded));
        // The clean object does not count; the first model fits, the second would pass 5 000 bytes.
        assert_eq!(r.state.records.len(), 2);
        assert!(
            !r.dir
                .path()
                .join("clean")
                .join(Delivery::path_for(&Id::new(sha256_hex(&b)).unwrap(), false))
                .exists()
        );
        assert!(
            !http.requests.lock().iter().any(|q| q.contains("https://h/b")),
            "nothing past the budget is fetched"
        );
        assert!(!r.state.complete);
    }
}
