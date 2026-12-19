//! `MalwareBazaar` (`mb`, design 6.2): JSON metadata, selection with quotas, and the capped, spaced download of
//! encrypted archives with back-off.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use detection_bench_schema::enums::{CorpusKind, Platform};
use detection_bench_schema::forms::{Date, Id, Label, Lineage, Name, Timestamp};
use detection_bench_schema::manifest::{Delivery, ManifestRecord, SCHEMA, Terms};
use serde::Deserialize;

use crate::env::{Clock, Sleeper};
use crate::http::{Http, HttpError, HttpResponse};
use crate::keyfmt::AuthKey;
use crate::redact::Redactor;
use crate::store::{FetchErrorRecord, FetchState, Meta, ObjectStore, Selected};
use crate::walker;

/// The `MalwareBazaar` API endpoint.
pub const MB_API: &str = "https://mb-api.abuse.ch/api/v1/";

/// One quota bucket of 6.2 step 2. The type strings are confirmed in the H1 trial.
#[derive(Debug, Clone, Copy)]
pub struct Bucket {
    pub name: &'static str,
    pub types: &'static [&'static str],
    pub quota: usize,
    pub platform: Platform,
}

/// The H2 quotas, about 5 500 objects.
pub const PLAN: &[Bucket] = &[
    Bucket {
        name: "elf",
        types: &["elf"],
        quota: 2000,
        platform: Platform::Linux,
    },
    Bucket {
        name: "shell",
        types: &["sh"],
        quota: 600,
        platform: Platform::Linux,
    },
    Bucket {
        name: "macos",
        types: &["macho", "dmg", "pkg"],
        quota: 400,
        platform: Platform::Macos,
    },
    Bucket {
        name: "python",
        types: &["py"],
        quota: 300,
        platform: Platform::Any,
    },
    Bucket {
        name: "javascript",
        types: &["js"],
        quota: 400,
        platform: Platform::Any,
    },
    Bucket {
        name: "office",
        types: &["doc", "docx", "xls", "xlsx", "xlsm", "ppt", "pptx", "rtf"],
        quota: 600,
        platform: Platform::Any,
    },
    Bucket {
        name: "pdf",
        types: &["pdf"],
        quota: 300,
        platform: Platform::Any,
    },
    Bucket {
        name: "archive",
        types: &["zip", "rar", "7z", "gz", "tar"],
        quota: 400,
        platform: Platform::Any,
    },
    Bucket {
        name: "pe",
        types: &["exe", "dll"],
        quota: 500,
        platform: Platform::Windows,
    },
];

/// Download limits (6.2 step 3, amended H1-e).
#[derive(Debug, Clone)]
pub struct MbConfig {
    pub api: String,
    pub daily_cap: u64,
    pub spacing: Duration,
    /// The back-off before the second try of a sample, doubled before each further try.
    pub backoff_start: Duration,
    pub backoff_max: Duration,
    /// Tries per sample on a transport error or a 5xx; then it is recorded as `retry_exhausted_<class>`.
    pub sample_tries: u32,
    /// The run stops once this many distinct samples in a row end as `retry_exhausted`.
    pub max_failures: u32,
    /// The run stops when more than this many samples in a row are refused (`refusal_streak`).
    pub max_refusals_in_row: u32,
    pub body_cap: u64,
    pub window_days: i64,
    /// Trial mode: at most this many objects per source type string.
    pub per_type_limit: Option<usize>,
    pub max_objects: Option<usize>,
    /// How many of the largest Linux and macOS families get a `get_siginfo` query.
    pub deep_families: usize,
}

impl Default for MbConfig {
    fn default() -> Self {
        Self {
            api: MB_API.to_owned(),
            daily_cap: 1500,
            spacing: Duration::from_secs(2),
            backoff_start: Duration::from_secs(60),
            backoff_max: Duration::from_secs(3600),
            sample_tries: 3,
            max_failures: 5,
            max_refusals_in_row: 10,
            body_cap: 256 << 20,
            window_days: 365,
            per_type_limit: None,
            max_objects: None,
            deep_families: 5,
        }
    }
}

/// Why a fetch stopped with an error. Display carries no URL, key or body.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MbError {
    #[error("query_status={0}")]
    QueryStatus(Label),
    #[error("http_status={0}")]
    HttpStatus(u16),
    #[error("metadata_unparsed")]
    Metadata,
    #[error("too_many_failures")]
    TooManyFailures,
    /// HTTP 429: the run stops at once and never retries a rate-limited API; a later run resumes.
    #[error("rate_limited")]
    RateLimited,
    #[error("transport")]
    Transport,
    /// A JSON answer to `get_file` that is not a documented refusal of one sample (a quota or account message,
    /// say): the run stops at once and the sample stays pending, so it is never silently refused.
    #[error("json_stop")]
    JsonStop,
    /// An HTTP 200 answer to `get_file` that is neither JSON nor a ZIP archive (an empty body or an HTML page,
    /// say): the run stops at once and the sample stays pending.
    #[error("body_stop")]
    BodyStop,
    /// More than [`MbConfig::max_refusals_in_row`] samples in a row were refused: the run stops, and the sample
    /// that would have exceeded the limit stays pending.
    #[error("refusal_streak")]
    RefusalStreak,
    #[error("store: {0}")]
    Store(String),
}

/// The phase of a fetch run a failure belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    Metadata,
    Download,
    /// The refusals recorded in the fetch state, earlier runs of the snapshot included.
    Recorded,
}

impl Phase {
    pub const fn word(self) -> &'static str {
        match self {
            Self::Metadata => "metadata",
            Self::Download => "download",
            Self::Recorded => "recorded",
        }
    }
}

/// At most this many `fail_class` lines; the rest are summed into one `fail_class=more` line.
pub const MAX_CLASS_LINES: usize = 32;

/// The failure counts of one run, printed as status lines whether the run passes or stops.
///
/// A class is built only from fixed words and numbers: `http_<status>`, `transport_<kind>`,
/// `refused_<walker reason>`, `refused_json_<status>`, `retry_exhausted_<class>`, `json_stop_<word>`,
/// `body_stop_<word>`, `refusal_streak`, `metadata_unparsed`, `query_status`, and for
/// `phase=recorded` the reasons of the fetch state. No URL, key, body or sample data is kept; the first failing
/// endpoint is kept as its host name alone.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FailStats {
    counts: BTreeMap<(Phase, String), u64>,
    first: Option<(Phase, String, String)>,
}

impl FailStats {
    /// Counts one failure of `class` in `phase` against the endpoint `url`.
    pub fn note(&mut self, phase: Phase, class: &str, url: &str, redactor: &Redactor) {
        *self.counts.entry((phase, class.to_owned())).or_insert(0) += 1;
        if self.first.is_none() {
            self.first = Some((phase, class.to_owned(), host_of(url, redactor)));
        }
    }

    /// Counts the reasons recorded in the fetch state under `phase=recorded`, so samples refused or exhausted in
    /// an earlier run of the snapshot stay countable after a resume. A reason that is not a plain word counts as
    /// `other`.
    pub fn note_recorded(&mut self, errors: &[FetchErrorRecord]) {
        for e in errors {
            let plain = !e.reason.is_empty()
                && e.reason.len() <= 64
                && e.reason
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                && e.reason.split('_').all(|run| run.len() < 20);
            let class = if plain { e.reason.as_str() } else { "other" };
            *self.counts.entry((Phase::Recorded, class.to_owned())).or_insert(0) += 1;
        }
    }

    pub fn total(&self) -> u64 {
        self.counts.values().sum()
    }

    /// The status lines: `fail_class=<class> phase=<phase> count=<n>` per class, at most
    /// [`MAX_CLASS_LINES`] of them, then `fail_host=<host> phase=<phase> class=<class>` for the first failure.
    pub fn lines(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .counts
            .iter()
            .take(MAX_CLASS_LINES)
            .map(|((phase, class), n)| format!("fail_class={class} phase={} count={n}", phase.word()))
            .collect();
        let rest: u64 = self.counts.values().skip(MAX_CLASS_LINES).sum();
        if rest > 0 {
            out.push(format!("fail_class=more phase=all count={rest}"));
        }
        if let Some((phase, class, host)) = &self.first {
            out.push(format!("fail_host={host} phase={} class={class}", phase.word()));
        }
        out
    }
}

/// The host of an endpoint, lowercase, or `invalid` when it is not a plain host name or address, holds a run
/// of 20 or more letters and digits, or the redactor finds key material in it.
fn host_of(url: &str, redactor: &Redactor) -> String {
    let host = reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
        .unwrap_or_default();
    let plain = !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-');
    // No run of 20 or more letters and digits: a key never rides in a host name, in any case.
    let no_long_run = host
        .split(|c: char| !c.is_ascii_alphanumeric())
        .all(|run| run.len() < 20);
    if plain && no_long_run && redactor.text(&host) == host {
        host
    } else {
        "invalid".to_owned()
    }
}

/// The failure class of a request error.
fn http_error_class(e: &HttpError) -> String {
    match e {
        HttpError::Transport(kind, _) => format!("transport_{}", kind.word()),
        HttpError::TooLarge(_) => "refused_too_large".to_owned(),
    }
}

/// How a download run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Every selected object is done.
    Complete,
    /// The daily cap was reached; the next run resumes from the state file.
    DailyCap,
}

#[derive(Deserialize)]
struct ApiResponse {
    query_status: String,
    #[serde(default)]
    data: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct ApiSample {
    sha256_hash: String,
    #[serde(default)]
    file_type: Option<String>,
    #[serde(default)]
    signature: Option<String>,
    #[serde(default)]
    tags: Option<Vec<String>>,
    #[serde(default)]
    first_seen: Option<String>,
}

/// A metadata record, already mapped to the string forms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    pub sha256: Id,
    pub file_type: Option<Label>,
    pub signature: Option<Name>,
    pub tags: Vec<Label>,
    pub first_seen: Option<Timestamp>,
}

fn map_first_seen(s: &str) -> Option<Timestamp> {
    Timestamp::new(format!("{}Z", s.trim().replacen(' ', "T", 1))).ok()
}

/// Parses a metadata response (`get_file_type`, `get_siginfo`, `get_recent`).
pub fn parse_metadata(resp: &HttpResponse) -> Result<Vec<Candidate>, MbError> {
    if resp.status != 200 {
        return Err(MbError::HttpStatus(resp.status));
    }
    let api: ApiResponse = serde_json::from_slice(&resp.body).map_err(|_| MbError::Metadata)?;
    match api.query_status.as_str() {
        "ok" => {}
        "no_results" => return Ok(Vec::new()),
        other => return Err(MbError::QueryStatus(Label::from_source(other))),
    }
    let samples: Vec<ApiSample> =
        serde_json::from_value(api.data.unwrap_or(serde_json::Value::Null)).map_err(|_| MbError::Metadata)?;
    Ok(samples
        .into_iter()
        .filter_map(|s| {
            Some(Candidate {
                sha256: Id::new(s.sha256_hash.to_ascii_lowercase()).ok()?,
                file_type: s.file_type.map(|t| Label::from_source(&t.to_ascii_lowercase())),
                signature: s
                    .signature
                    .filter(|v| !v.trim().is_empty())
                    .map(|v| Name::from_source(v.trim())),
                tags: s
                    .tags
                    .unwrap_or_default()
                    .iter()
                    .map(|t| Label::from_source(&t.to_ascii_lowercase()))
                    .collect(),
                first_seen: s.first_seen.as_deref().and_then(map_first_seen),
            })
        })
        .collect())
}

async fn query<H: Http>(
    http: &H,
    cfg: &MbConfig,
    key: &AuthKey,
    form: &[(&str, &str)],
    redactor: &Redactor,
    fails: &mut FailStats,
) -> Result<Vec<Candidate>, MbError> {
    let resp = match http.post_form(&cfg.api, form, Some(key), 64 << 20).await {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(url = %redactor.url(&cfg.api), error = %redactor.text(&e.to_string()), "metadata request failed");
            fails.note(Phase::Metadata, &http_error_class(&e), &cfg.api, redactor);
            return Err(MbError::Transport);
        }
    };
    tracing::info!(url = %redactor.url(&cfg.api), status = resp.status, "metadata response");
    if resp.status == 429 {
        fails.note(Phase::Metadata, "http_429", &cfg.api, redactor);
        return Err(MbError::RateLimited);
    }
    let parsed = parse_metadata(&resp);
    if let Err(e) = &parsed {
        let class = match e {
            MbError::HttpStatus(s) => format!("http_{s}"),
            MbError::QueryStatus(_) => "query_status".to_owned(),
            _ => "metadata_unparsed".to_owned(),
        };
        fails.note(Phase::Metadata, &class, &cfg.api, redactor);
    }
    parsed
}

/// Collects candidates: `get_file_type` per plan type, `get_siginfo` for the largest Linux and macOS
/// families, and `get_recent`.
pub async fn collect_metadata<H: Http>(
    http: &H,
    cfg: &MbConfig,
    key: &AuthKey,
    redactor: &Redactor,
    fails: &mut FailStats,
) -> Result<Vec<Candidate>, MbError> {
    let mut all = Vec::new();
    for t in PLAN.iter().flat_map(|b| b.types.iter()) {
        let limit = cfg.per_type_limit.map_or_else(|| "1000".to_owned(), |l| l.to_string());
        all.extend(
            query(
                http,
                cfg,
                key,
                &[("query", "get_file_type"), ("file_type", t), ("limit", &limit)],
                redactor,
                fails,
            )
            .await?,
        );
    }
    if cfg.per_type_limit.is_none() {
        let mut fam: BTreeMap<String, usize> = BTreeMap::new();
        for c in &all {
            let deep = c
                .file_type
                .as_ref()
                .is_some_and(|t| matches!(t.as_str(), "elf" | "sh" | "macho" | "dmg" | "pkg"));
            if let (true, Some(sig)) = (deep, &c.signature) {
                *fam.entry(sig.to_string()).or_insert(0) += 1;
            }
        }
        let mut top: Vec<(String, usize)> = fam.into_iter().filter(|(s, _)| s != "invalid").collect();
        top.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        for (sig, _) in top.into_iter().take(cfg.deep_families) {
            all.extend(
                query(
                    http,
                    cfg,
                    key,
                    &[("query", "get_siginfo"), ("signature", &sig), ("limit", "1000")],
                    redactor,
                    fails,
                )
                .await?,
            );
        }
        all.extend(
            query(
                http,
                cfg,
                key,
                &[("query", "get_recent"), ("selector", "time")],
                redactor,
                fails,
            )
            .await?,
        );
    }
    Ok(all)
}

/// Selects objects per bucket: newest first inside the window, quota per bucket, at most 15% of a bucket's
/// quota per family, optional trial limits.
pub fn select(candidates: Vec<Candidate>, cfg: &MbConfig, now_unix: i64) -> Vec<Selected> {
    let cutoff = now_unix - cfg.window_days * 86_400;
    let mut seen = BTreeSet::new();
    let mut cands: Vec<Candidate> = candidates
        .into_iter()
        .filter(|c| {
            c.first_seen
                .as_ref()
                .is_some_and(|f| f.unix() >= cutoff && f.unix() <= now_unix)
        })
        .filter(|c| seen.insert(c.sha256.clone()))
        .collect();
    cands.sort_by(|a, b| b.first_seen.cmp(&a.first_seen).then_with(|| a.sha256.cmp(&b.sha256)));
    let mut out = Vec::new();
    for bucket in PLAN {
        let quota = bucket.quota;
        let family_cap = (quota * 15 / 100).max(1);
        let mut per_family: BTreeMap<Label, usize> = BTreeMap::new();
        let mut per_type: BTreeMap<Label, usize> = BTreeMap::new();
        let mut taken = 0usize;
        for c in &cands {
            let Some(t) = c.file_type.as_ref().filter(|t| bucket.types.contains(&t.as_str())) else {
                continue;
            };
            let family = Label::family_from_signature(c.signature.as_ref().map(Name::as_str));
            let fcount = per_family.get(&family).copied().unwrap_or(0);
            let tcount = per_type.get(t).copied().unwrap_or(0);
            if taken >= quota || fcount >= family_cap || cfg.per_type_limit.is_some_and(|l| tcount >= l) {
                continue;
            }
            per_family.insert(family.clone(), fcount + 1);
            per_type.insert(t.clone(), tcount + 1);
            taken += 1;
            out.push(Selected {
                source_ref: c.sha256.to_string(),
                file_type: Some(t.clone()),
                signature: c.signature.clone(),
                tags: c.tags.clone(),
                first_seen: c.first_seen.clone(),
                family,
                platform: bucket.platform,
            });
        }
    }
    if let Some(max) = cfg.max_objects {
        out.truncate(max);
    }
    out
}

/// Builds the manifest record of a stored delivery.
pub fn record_for(
    sel: &Selected,
    delivered: &Id,
    source: &Label,
    terms: &Terms,
    source_ref: Lineage,
    now_unix: i64,
) -> ManifestRecord {
    ManifestRecord {
        schema: SCHEMA.to_owned(),
        object_sha256: None,
        deliveries: vec![Delivery {
            delivered_sha256: delivered.clone(),
            delivered_path: Delivery::path_for(delivered, true),
            member: None,
            source: source.clone(),
            source_ref,
            fetched_at: Timestamp::from_unix(now_unix),
            terms: terms.clone(),
        }],
        first_seen: sel.first_seen.clone(),
        source_signature: sel.signature.clone(),
        source_tags: sel.tags.clone(),
        source_file_type: sel.file_type.clone(),
        family: sel.family.clone(),
        platform: sel.platform,
        corpus_kind: CorpusKind::Malware,
        size: None,
        partial: false,
        ranges: Vec::new(),
    }
}

/// The `get_file` answers that refuse one sample for good, with the reason recorded for each.
///
/// These are the `query_status` values the `MalwareBazaar` API documents for "Download malware sample" that
/// concern the sample itself. Every other JSON answer stops the run.
pub const FILE_REFUSALS: &[(&str, &str)] = &[
    ("file_not_found", "json_file_not_found"),
    ("illegal_sha256_hash", "json_illegal_sha256_hash"),
];

/// The other documented `query_status` values, named in the class `json_stop_<word>` of a stopped run.
///
/// Any value outside this list is `other`, and a body without a string `query_status` is `unparsed`. The
/// source's own text is never printed.
pub const FILE_STOP_WORDS: &[&str] = &[
    "no_sha256_hash",
    "http_post_expected",
    "no_api_key",
    "user_blacklisted",
    "unknown_auth_key",
    "ok",
];

/// Classifies a JSON answer to `get_file`: a documented per-sample refusal, or a stop of the run.
fn classify_file_json(body: &[u8]) -> FileOutcome {
    #[derive(Deserialize)]
    struct Status {
        query_status: String,
    }
    let Ok(status) = serde_json::from_slice::<Status>(body) else {
        return FileOutcome::JsonStop("unparsed");
    };
    let qs = status.query_status.as_str();
    if let Some((_, reason)) = FILE_REFUSALS.iter().find(|(s, _)| *s == qs) {
        return FileOutcome::Refused(reason);
    }
    FileOutcome::JsonStop(FILE_STOP_WORDS.iter().find(|w| **w == qs).copied().unwrap_or("other"))
}

/// The local file header signature that every `get_file` sample archive starts with.
const ZIP_LOCAL_HEADER: &[u8] = b"PK\x03\x04";

/// The class word of a non-JSON HTTP 200 answer that is not a sample archive at all, or `None` when the body starts
/// like a ZIP archive (which the walker then checks): `empty` for no bytes or only whitespace, `html` when the
/// first other byte is `<`, `not_zip` for anything else.
fn body_stop_word(body: &[u8]) -> Option<&'static str> {
    if body.starts_with(ZIP_LOCAL_HEADER) {
        return None;
    }
    Some(match body.iter().find(|b| !b.is_ascii_whitespace()) {
        None => "empty",
        Some(b'<') => "html",
        Some(_) => "not_zip",
    })
}

/// What one `get_file` request produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileOutcome {
    /// Bytes that passed the walker.
    Archive(Vec<u8>),
    /// A refusal recorded as `fetch_error` with this reason.
    Refused(&'static str),
    /// A JSON answer that is not a documented refusal of the sample: the run stops (class `json_stop_<word>`).
    JsonStop(&'static str),
    /// A non-JSON answer that is not a ZIP archive at all: the run stops (class `body_stop_<word>`).
    BodyStop(&'static str),
    /// A retryable failure (5xx, transport), with its failure class.
    Retry(String),
    /// HTTP 429: never retried.
    RateLimited,
    /// A non-retryable HTTP status.
    Fatal(u16),
}

/// One `get_file` request with redacted logging (15.3).
pub async fn get_file<H: Http>(
    http: &H,
    api: &str,
    key: &AuthKey,
    sha256: &str,
    body_cap: u64,
    redactor: &Redactor,
) -> FileOutcome {
    let url = redactor.url(api);
    match http
        .post_form(
            api,
            &[("query", "get_file"), ("sha256_hash", sha256)],
            Some(key),
            body_cap,
        )
        .await
    {
        Err(HttpError::TooLarge(_)) => {
            tracing::warn!(%url, "get_file body too large");
            FileOutcome::Refused("too_large")
        }
        Err(e) => {
            tracing::warn!(%url, error = %redactor.text(&e.to_string()), "get_file failed");
            FileOutcome::Retry(http_error_class(&e))
        }
        Ok(r) if r.status == 429 => {
            tracing::warn!(%url, status = r.status, "get_file rate limited");
            FileOutcome::RateLimited
        }
        Ok(r) if r.status >= 500 => {
            tracing::warn!(%url, status = r.status, "get_file retryable status");
            FileOutcome::Retry(format!("http_{}", r.status))
        }
        Ok(r) if r.status != 200 => {
            tracing::warn!(%url, status = r.status, body = %redactor.body_excerpt(&r.body), "get_file refused");
            FileOutcome::Fatal(r.status)
        }
        Ok(r) if r.looks_like_json() => {
            tracing::info!(%url, body = %redactor.body_excerpt(&r.body), "get_file returned JSON");
            classify_file_json(&r.body)
        }
        Ok(r) => {
            if let Some(word) = body_stop_word(&r.body) {
                tracing::warn!(%url, word, "get_file answer is not an archive");
                return FileOutcome::BodyStop(word);
            }
            match walker::walk(&r.body, true) {
                Ok(_) => FileOutcome::Archive(r.body),
                Err(e) => {
                    tracing::info!(%url, reason = e.reason(), "get_file archive refused by the walker");
                    FileOutcome::Refused(e.reason())
                }
            }
        }
    }
}

/// The download loop of 6.2 step 3 (amended H1-e).
///
/// At most `daily_cap` requests per UTC day and `spacing` between requests. A transport error or a 5xx gets at
/// most `sample_tries` tries on that sample, with back-off from `backoff_start` doubling to `backoff_max`; then
/// the sample is recorded in the fetch state as `retry_exhausted_<class>` (never in a snapshot), marked done so
/// a resume skips it, and the run moves on. The run stops with `too_many_failures` once `max_failures`
/// distinct samples in a row end that way, at once with `rate_limited` on HTTP 429, at once with `json_stop` on a
/// JSON answer that is not a documented refusal of the sample (`file_not_found`, `illegal_sha256_hash`), at once
/// with `body_stop` on any other answer that is not a ZIP archive at all, and with `refusal_streak` instead of
/// refusing a sample when `max_refusals_in_row` samples in a row were already refused; a stopped sample is not
/// marked done. The state is saved after every object.
#[allow(clippy::too_many_arguments)]
pub async fn download<H: Http, T: Clock + Sleeper>(
    http: &H,
    key: &AuthKey,
    store: &ObjectStore,
    meta: &Meta,
    state: &mut FetchState,
    terms: &Terms,
    cfg: &MbConfig,
    time: &T,
    redactor: &Redactor,
    fails: &mut FailStats,
) -> Result<Outcome, MbError> {
    let source = Label::new(state.source.as_str()).map_err(|_| MbError::Store("source".to_owned()))?;
    let save = |st: &FetchState| meta.save_state(st).map_err(|e| MbError::Store(e.to_string()));
    // Tries on the current sample, and distinct samples in a row that ended as `retry_exhausted`.
    let mut tries = 0u32;
    let mut exhausted_in_row = 0u32;
    // Samples in a row that were refused; a stored sample or an exhausted one ends the row.
    let mut refused_in_row = 0u32;
    let mut first = true;
    // Collected first: the loop mutates `state`, which the filter borrows.
    #[allow(clippy::needless_collect)]
    let pending: Vec<Selected> = state
        .selection
        .iter()
        .filter(|s| !state.is_done(&s.source_ref))
        .cloned()
        .collect();
    let mut queue = pending.into_iter();
    let mut current = queue.next();
    while let Some(sel) = current.clone() {
        let today = Date::from_unix(time.now_unix());
        if state.requests_on(&today) >= cfg.daily_cap {
            save(state)?;
            return Ok(Outcome::DailyCap);
        }
        if !first {
            time.sleep(cfg.spacing).await;
        }
        first = false;
        state.count_request(&Date::from_unix(time.now_unix()));
        match get_file(http, &cfg.api, key, &sel.source_ref, cfg.body_cap, redactor).await {
            FileOutcome::RateLimited => {
                fails.note(Phase::Download, "http_429", &cfg.api, redactor);
                save(state)?;
                return Err(MbError::RateLimited);
            }
            FileOutcome::Retry(class) => {
                fails.note(Phase::Download, &class, &cfg.api, redactor);
                tries += 1;
                if tries < cfg.sample_tries {
                    let factor = 1u32.checked_shl(tries - 1).unwrap_or(u32::MAX);
                    time.sleep(cfg.backoff_start.saturating_mul(factor).min(cfg.backoff_max))
                        .await;
                    continue;
                }
                let reason = format!("retry_exhausted_{class}");
                fails.note(Phase::Download, &reason, &cfg.api, redactor);
                state.errors.push(FetchErrorRecord {
                    source_ref: sel.source_ref.clone(),
                    reason,
                });
                state.done.push(sel.source_ref.clone());
                save(state)?;
                tries = 0;
                refused_in_row = 0;
                exhausted_in_row += 1;
                if exhausted_in_row >= cfg.max_failures {
                    return Err(MbError::TooManyFailures);
                }
                current = queue.next();
                continue;
            }
            FileOutcome::JsonStop(word) => {
                fails.note(Phase::Download, &format!("json_stop_{word}"), &cfg.api, redactor);
                save(state)?;
                return Err(MbError::JsonStop);
            }
            FileOutcome::BodyStop(word) => {
                fails.note(Phase::Download, &format!("body_stop_{word}"), &cfg.api, redactor);
                save(state)?;
                return Err(MbError::BodyStop);
            }
            FileOutcome::Fatal(status) => {
                fails.note(Phase::Download, &format!("http_{status}"), &cfg.api, redactor);
                save(state)?;
                return Err(MbError::HttpStatus(status));
            }
            FileOutcome::Refused(reason) => {
                if refused_in_row >= cfg.max_refusals_in_row {
                    fails.note(Phase::Download, "refusal_streak", &cfg.api, redactor);
                    save(state)?;
                    return Err(MbError::RefusalStreak);
                }
                refused_in_row += 1;
                fails.note(Phase::Download, &format!("refused_{reason}"), &cfg.api, redactor);
                state.errors.push(FetchErrorRecord {
                    source_ref: sel.source_ref.clone(),
                    reason: reason.to_owned(),
                });
            }
            FileOutcome::Archive(bytes) => {
                refused_in_row = 0;
                let delivered = store.put(&bytes, true).map_err(|e| MbError::Store(e.to_string()))?;
                let source_ref = Lineage::new(sel.source_ref.as_str()).map_err(|_| MbError::Store("ref".to_owned()))?;
                state.records.push(record_for(
                    &sel,
                    &delivered,
                    &source,
                    terms,
                    source_ref,
                    time.now_unix(),
                ));
            }
        }
        tries = 0;
        exhausted_in_row = 0;
        state.done.push(sel.source_ref.clone());
        save(state)?;
        current = queue.next();
    }
    state.complete = true;
    save(state)?;
    Ok(Outcome::Complete)
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation, clippy::format_collect)]
pub(crate) mod tests {
    use std::collections::VecDeque;
    use std::sync::Arc;

    use detection_bench_schema::enums::{HashPublication, MlUse};
    use parking_lot::Mutex;

    use super::*;
    use crate::env::fake::FakeTime;
    use crate::keyfmt::tests::{TEST_KEY, key_from};
    use crate::walker::fixtures::{Entry, archive};

    /// A scripted HTTP double that records every request.
    #[derive(Clone, Default)]
    pub struct MockHttp {
        pub responses: Arc<Mutex<VecDeque<Result<HttpResponse, HttpError>>>>,
        pub default: Option<HttpResponse>,
        pub requests: Arc<Mutex<Vec<String>>>,
    }

    pub fn ok(body: Vec<u8>) -> HttpResponse {
        HttpResponse {
            status: 200,
            content_type: None,
            body,
        }
    }

    impl MockHttp {
        fn next(&self, desc: String) -> Result<HttpResponse, HttpError> {
            self.requests.lock().push(desc);
            self.responses.lock().pop_front().unwrap_or_else(|| {
                self.default.clone().ok_or_else(|| {
                    HttpError::Transport(crate::http::TransportKind::Connect, "no scripted response".to_owned())
                })
            })
        }
    }

    impl Http for MockHttp {
        fn post_form(
            &self,
            url: &str,
            form: &[(&str, &str)],
            _auth: Option<&AuthKey>,
            _cap: u64,
        ) -> impl std::future::Future<Output = Result<HttpResponse, HttpError>> {
            std::future::ready(self.next(format!("POST {url} {form:?}")))
        }
        fn get(
            &self,
            url: &str,
            range: Option<(u64, u64)>,
            _cap: u64,
        ) -> impl std::future::Future<Output = Result<HttpResponse, HttpError>> {
            std::future::ready(self.next(format!("GET {url} {range:?}")))
        }
        fn post_json(
            &self,
            url: &str,
            body: &serde_json::Value,
            _cap: u64,
        ) -> impl std::future::Future<Output = Result<HttpResponse, HttpError>> {
            std::future::ready(self.next(format!("JSON {url} {body}")))
        }
    }

    pub fn terms() -> Terms {
        Terms {
            benchmark: true,
            ml_use: MlUse::Forbidden,
            consent_ref: None,
            hash_publication: HashPublication::Allowed,
        }
    }

    pub fn selection(n: usize) -> Vec<Selected> {
        (0..n)
            .map(|i| Selected {
                source_ref: format!("{i:064x}"),
                file_type: Some(Label::new("elf").unwrap()),
                signature: Some(Name::new("Mirai").unwrap()),
                tags: vec![],
                first_seen: Some(Timestamp::new("2026-11-30T12:00:00Z").unwrap()),
                family: Label::new("mirai").unwrap(),
                platform: Platform::Linux,
            })
            .collect()
    }

    pub fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    const NOON_2026_12_08: i64 = 1_796_731_200;

    #[test]
    fn fetch_respects_daily_cap() {
        let dir = tempfile::tempdir().unwrap();
        let store = ObjectStore::new(dir.path().join("corpus"));
        let meta = Meta::new(dir.path().join("meta"));
        let http = MockHttp {
            default: Some(ok(archive(&[Entry::Aes("x")]))),
            ..MockHttp::default()
        };
        let time = FakeTime::at(NOON_2026_12_08);
        let key = key_from(TEST_KEY);
        let cfg = MbConfig {
            daily_cap: 3,
            ..MbConfig::default()
        };
        let mut st = FetchState {
            source: "mb".into(),
            snapshot: "corpus-20261208".into(),
            ..FetchState::default()
        };
        st.selection = selection(5);
        let out = rt().block_on(download(
            &http,
            &key,
            &store,
            &meta,
            &mut st,
            &terms(),
            &cfg,
            &time,
            &Redactor::default(),
            &mut FailStats::default(),
        ));
        assert_eq!(out, Ok(Outcome::DailyCap));
        assert_eq!(http.requests.lock().len(), 3);
        assert_eq!(st.done.len(), 3);
        assert!(!st.complete);
        // Requests were spaced by 2 s.
        assert_eq!(time.sleeps.lock().as_slice(), &[Duration::from_secs(2); 2]);
        // The state survives a restart; the same day still refuses, the next UTC day resumes.
        let mut st = meta
            .load_state(&Label::new("mb").unwrap(), &Label::new("corpus-20261208").unwrap())
            .unwrap();
        let again = rt().block_on(download(
            &http,
            &key,
            &store,
            &meta,
            &mut st,
            &terms(),
            &cfg,
            &time,
            &Redactor::default(),
            &mut FailStats::default(),
        ));
        assert_eq!(again, Ok(Outcome::DailyCap));
        assert_eq!(http.requests.lock().len(), 3);
        time.advance(86_400);
        let next = rt().block_on(download(
            &http,
            &key,
            &store,
            &meta,
            &mut st,
            &terms(),
            &cfg,
            &time,
            &Redactor::default(),
            &mut FailStats::default(),
        ));
        assert_eq!(next, Ok(Outcome::Complete));
        assert_eq!(http.requests.lock().len(), 5);
        assert_eq!(st.records.len(), 5);
        assert!(st.complete);
    }

    #[test]
    fn fetch_rejects_json_error_body() {
        let dir = tempfile::tempdir().unwrap();
        let store = ObjectStore::new(dir.path().join("corpus"));
        let meta = Meta::new(dir.path().join("meta"));
        let json = br#"{"query_status":"file_not_found"}"#.to_vec();
        let http = MockHttp {
            default: Some(ok(json)),
            ..MockHttp::default()
        };
        let time = FakeTime::at(NOON_2026_12_08);
        let key = key_from(TEST_KEY);
        let mut st = FetchState {
            source: "mb".into(),
            snapshot: "s".into(),
            ..FetchState::default()
        };
        st.selection = selection(1);
        let out = rt().block_on(download(
            &http,
            &key,
            &store,
            &meta,
            &mut st,
            &terms(),
            &MbConfig::default(),
            &time,
            &Redactor::default(),
            &mut FailStats::default(),
        ));
        assert_eq!(out, Ok(Outcome::Complete));
        assert_eq!(st.records.len(), 0);
        assert_eq!(
            st.errors.first().map(|e| e.reason.as_str()),
            Some("json_file_not_found")
        );
        assert!(!dir.path().join("corpus/objects").exists(), "nothing may be written");
        // An unencrypted archive is refused the same way.
        let http = MockHttp {
            default: Some(ok(archive(&[Entry::Plain("x")]))),
            ..MockHttp::default()
        };
        let mut st = FetchState {
            source: "mb".into(),
            snapshot: "t".into(),
            ..FetchState::default()
        };
        st.selection = selection(1);
        rt().block_on(download(
            &http,
            &key,
            &store,
            &meta,
            &mut st,
            &terms(),
            &MbConfig::default(),
            &time,
            &Redactor::default(),
            &mut FailStats::default(),
        ))
        .unwrap();
        assert_eq!(st.errors.first().map(|e| e.reason.as_str()), Some("unencrypted_member"));
        assert!(!dir.path().join("corpus/objects").exists());
    }

    #[test]
    fn get_file_json_answers_are_classified() {
        let c = |b: &str| classify_file_json(b.as_bytes());
        // The two documented per-sample refusals of `get_file`.
        assert_eq!(
            c(r#"{"query_status":"file_not_found"}"#),
            FileOutcome::Refused("json_file_not_found")
        );
        assert_eq!(
            c(r#"{"query_status":"illegal_sha256_hash","data":null}"#),
            FileOutcome::Refused("json_illegal_sha256_hash")
        );
        // Every other documented value stops the run under its own word.
        for w in FILE_STOP_WORDS {
            assert_eq!(
                c(&format!(r#"{{"query_status":"{w}"}}"#)),
                FileOutcome::JsonStop(w),
                "{w}"
            );
        }
        // `illegal_hash` is the `get_info` name, not a documented `get_file` answer; unknown values (a quota
        // message, say) stop as `other`, and the source's text is never kept.
        for v in ["illegal_hash", "daily_download_limit_reached", "FILE_NOT_FOUND", ""] {
            assert_eq!(
                c(&format!(r#"{{"query_status":"{v}"}}"#)),
                FileOutcome::JsonStop("other"),
                "{v}"
            );
        }
        // A body without a string `query_status` stops as `unparsed`.
        for b in [
            "[]",
            r#"{"data":1}"#,
            r#"{"query_status":5}"#,
            r#"{"query_status":null}"#,
            "{not json",
            "",
        ] {
            assert_eq!(c(b), FileOutcome::JsonStop("unparsed"), "{b}");
        }
    }

    #[test]
    fn json_stop_halts_the_run_and_keeps_the_sample_pending() {
        let run = Run::new();
        let quota = HttpResponse {
            status: 200,
            content_type: Some("application/json".into()),
            body: br#"{"query_status":"daily_download_limit_reached","data":"come back tomorrow"}"#.to_vec(),
        };
        let http = scripted(
            vec![Ok(ok(archive(&[Entry::Aes("x")]))), Ok(quota)],
            ok(archive(&[Entry::Aes("y")])),
        );
        let mut st = Run::state(3);
        let (out, fails) = run.go(&http, &mut st);
        assert_eq!(out, Err(MbError::JsonStop));
        assert_eq!(out.unwrap_err().to_string(), "json_stop");
        assert_eq!(
            http.requests.lock().len(),
            2,
            "no retry and no further sample after the stop"
        );
        assert_eq!(run.sleeps(), vec![2], "no back-off");
        assert_eq!((st.records.len(), st.errors.len(), st.done.len()), (1, 0, 1));
        assert!(
            !st.is_done(&format!("{:064x}", 1)),
            "the stopped sample is never marked refused"
        );
        assert!(!st.complete);
        let lines = fails.lines();
        assert_eq!(
            lines,
            vec![
                "fail_class=json_stop_other phase=download count=1".to_owned(),
                "fail_host=mb-api.abuse.ch phase=download class=json_stop_other".to_owned(),
            ]
        );
        for l in &lines {
            assert!(
                capture_safe(l) && !l.contains("daily") && !l.contains("tomorrow"),
                "{l}"
            );
        }
        // The saved state is the same, and the resume asks for the stopped sample again.
        let mut st = run
            .meta
            .load_state(&Label::new("mb").unwrap(), &Label::new("corpus-20261208").unwrap())
            .unwrap();
        assert_eq!((st.done.len(), st.errors.len()), (1, 0));
        let http = MockHttp {
            default: Some(ok(archive(&[Entry::Aes("y")]))),
            ..MockHttp::default()
        };
        assert_eq!(run.go(&http, &mut st).0, Ok(Outcome::Complete));
        assert!(
            http.requests
                .lock()
                .first()
                .is_some_and(|r| r.contains(&format!("{:064x}", 1)))
        );
        assert_eq!((st.records.len(), st.errors.len()), (3, 0));
        // A JSON content type over a body that is not JSON stops the same way, as `unparsed`.
        let run = Run::new();
        let odd = HttpResponse {
            status: 200,
            content_type: Some("application/json".into()),
            body: b"PK\x03\x04 not json".to_vec(),
        };
        let http = scripted(vec![Ok(odd)], ok(archive(&[Entry::Aes("x")])));
        let mut st = Run::state(2);
        let (out, fails) = run.go(&http, &mut st);
        assert_eq!(out, Err(MbError::JsonStop));
        assert_eq!(
            fails.lines().first().map(String::as_str),
            Some("fail_class=json_stop_unparsed phase=download count=1")
        );
        assert!(st.done.is_empty() && st.errors.is_empty());
        // A documented refusal is recorded and the run goes on.
        let run = Run::new();
        let illegal = ok(br#"{"query_status":"illegal_sha256_hash"}"#.to_vec());
        let http = scripted(vec![Ok(illegal)], ok(archive(&[Entry::Aes("x")])));
        let mut st = Run::state(2);
        let (out, fails) = run.go(&http, &mut st);
        assert_eq!(out, Ok(Outcome::Complete));
        assert_eq!(
            st.errors,
            vec![FetchErrorRecord {
                source_ref: format!("{:064x}", 0),
                reason: "json_illegal_sha256_hash".into(),
            }]
        );
        assert_eq!(st.records.len(), 1);
        assert_eq!(
            fails.lines().first().map(String::as_str),
            Some("fail_class=refused_json_illegal_sha256_hash phase=download count=1")
        );
    }

    #[test]
    fn non_archive_answers_stop_the_run() {
        // Only a body that starts like a ZIP archive goes to the walker; anything else is not a sample.
        assert_eq!(body_stop_word(b""), Some("empty"));
        assert_eq!(body_stop_word(b" \r\n\t"), Some("empty"));
        assert_eq!(
            body_stop_word(b"<!DOCTYPE html><title>Maintenance</title>"),
            Some("html")
        );
        assert_eq!(body_stop_word(b"\n  <html>"), Some("html"));
        assert_eq!(body_stop_word(b"Service temporarily unavailable"), Some("not_zip"));
        assert_eq!(body_stop_word(b"\x1f\x8b\x08\x00"), Some("not_zip"));
        assert_eq!(
            body_stop_word(b"PK\x05\x06"),
            Some("not_zip"),
            "an empty archive holds no sample"
        );
        assert_eq!(body_stop_word(b"PK\x03\x04"), None);
        assert_eq!(body_stop_word(&archive(&[Entry::Aes("x")])), None);
        for (body, word) in [
            (b"".to_vec(), "empty"),
            (b"<html><body>Please log in</body></html>".to_vec(), "html"),
            (b"daily download limit reached, come back tomorrow".to_vec(), "not_zip"),
        ] {
            let run = Run::new();
            let http = scripted(
                vec![Ok(ok(archive(&[Entry::Aes("x")]))), Ok(ok(body))],
                ok(archive(&[Entry::Aes("y")])),
            );
            let mut st = Run::state(3);
            let (out, fails) = run.go(&http, &mut st);
            assert_eq!(out, Err(MbError::BodyStop), "{word}");
            assert_eq!(out.unwrap_err().to_string(), "body_stop");
            assert_eq!(
                http.requests.lock().len(),
                2,
                "no retry and no further sample after the stop"
            );
            assert_eq!((st.records.len(), st.errors.len(), st.done.len()), (1, 0, 1));
            assert!(!st.is_done(&format!("{:064x}", 1)), "the stopped sample stays pending");
            assert!(!st.complete);
            let lines = fails.lines();
            assert_eq!(
                lines,
                vec![
                    format!("fail_class=body_stop_{word} phase=download count=1"),
                    format!("fail_host=mb-api.abuse.ch phase=download class=body_stop_{word}"),
                ]
            );
            for l in &lines {
                assert!(
                    capture_safe(l) && !l.contains("log in") && !l.contains("tomorrow"),
                    "{l}"
                );
            }
            let saved = run
                .meta
                .load_state(&Label::new("mb").unwrap(), &Label::new("corpus-20261208").unwrap())
                .unwrap();
            assert_eq!((saved.done.len(), saved.errors.len()), (1, 0));
        }
        // A body that starts like an archive but breaks its structure is still one refused sample.
        let run = Run::new();
        let http = scripted(
            vec![Ok(ok(b"PK\x03\x04 broken".to_vec()))],
            ok(archive(&[Entry::Aes("x")])),
        );
        let mut st = Run::state(2);
        assert_eq!(run.go(&http, &mut st).0, Ok(Outcome::Complete));
        assert_eq!(st.errors.first().map(|e| e.reason.as_str()), Some("structure"));
        assert_eq!(st.records.len(), 1);
    }

    #[test]
    fn more_than_ten_refusals_in_a_row_stop_the_run() {
        let refused = || Ok(ok(br#"{"query_status":"file_not_found"}"#.to_vec()));
        // Ten refusals, one stored sample (which ends the row), then refusals until the row passes ten.
        let mut head: Vec<Result<HttpResponse, HttpError>> = (0..10).map(|_| refused()).collect();
        head.push(Ok(ok(archive(&[Entry::Aes("x")]))));
        let run = Run::new();
        let http = scripted(head, ok(br#"{"query_status":"file_not_found"}"#.to_vec()));
        let mut st = Run::state(30);
        let (out, fails) = run.go(&http, &mut st);
        assert_eq!(out, Err(MbError::RefusalStreak));
        assert_eq!(out.unwrap_err().to_string(), "refusal_streak");
        assert_eq!(http.requests.lock().len(), 10 + 1 + 11);
        assert_eq!((st.records.len(), st.errors.len(), st.done.len()), (1, 20, 21));
        assert!(
            !st.is_done(&format!("{:064x}", 21)),
            "the sample past the limit stays pending"
        );
        assert!(!st.complete);
        let lines = fails.lines();
        assert_eq!(
            lines,
            vec![
                "fail_class=refusal_streak phase=download count=1".to_owned(),
                "fail_class=refused_json_file_not_found phase=download count=20".to_owned(),
                "fail_host=mb-api.abuse.ch phase=download class=refused_json_file_not_found".to_owned(),
            ]
        );
        assert!(lines.iter().all(|l| capture_safe(l)));
        // Exactly ten refusals in a row are within the limit, and an exhausted sample also ends the row.
        let mut head: Vec<Result<HttpResponse, HttpError>> = (0..10).map(|_| refused()).collect();
        head.extend([Ok(status(503)), Ok(status(503)), Ok(status(503))]);
        head.extend((0..10).map(|_| refused()));
        let run = Run::new();
        let http = scripted(head, ok(archive(&[Entry::Aes("x")])));
        let mut st = Run::state(22);
        assert_eq!(run.go(&http, &mut st).0, Ok(Outcome::Complete));
        assert_eq!((st.records.len(), st.errors.len()), (1, 21));
    }

    fn status(code: u16) -> HttpResponse {
        HttpResponse {
            status: code,
            content_type: None,
            body: vec![],
        }
    }

    /// A temporary corpus and meta volume with a fake clock, for download runs.
    struct Run {
        _dir: tempfile::TempDir,
        store: ObjectStore,
        meta: Meta,
        time: FakeTime,
    }

    impl Run {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            Self {
                store: ObjectStore::new(dir.path().join("corpus")),
                meta: Meta::new(dir.path().join("meta")),
                time: FakeTime::at(NOON_2026_12_08),
                _dir: dir,
            }
        }

        fn state(n: usize) -> FetchState {
            let mut st = FetchState {
                source: "mb".into(),
                snapshot: "corpus-20261208".into(),
                ..FetchState::default()
            };
            st.selection = selection(n);
            st
        }

        fn go(&self, http: &MockHttp, st: &mut FetchState) -> (Result<Outcome, MbError>, FailStats) {
            let mut fails = FailStats::default();
            let out = rt().block_on(download(
                http,
                &key_from(TEST_KEY),
                &self.store,
                &self.meta,
                st,
                &terms(),
                &MbConfig::default(),
                &self.time,
                &Redactor::default(),
                &mut fails,
            ));
            (out, fails)
        }

        fn sleeps(&self) -> Vec<u64> {
            self.time.sleeps.lock().iter().map(Duration::as_secs).collect()
        }
    }

    fn scripted(head: Vec<Result<HttpResponse, HttpError>>, default: HttpResponse) -> MockHttp {
        MockHttp {
            responses: Arc::new(Mutex::new(VecDeque::from(head))),
            default: Some(default),
            ..MockHttp::default()
        }
    }

    #[test]
    fn one_bad_sample_is_skipped_after_three_tries() {
        let run = Run::new();
        let http = scripted(
            vec![Ok(status(503)), Ok(status(503)), Ok(status(503))],
            ok(archive(&[Entry::Aes("x")])),
        );
        let mut st = Run::state(3);
        let (out, fails) = run.go(&http, &mut st);
        assert_eq!(out, Ok(Outcome::Complete));
        assert_eq!(
            http.requests.lock().len(),
            5,
            "three tries on the bad sample, one on each other"
        );
        // Back-off 60 s and 120 s between the tries, the 2 s spacing before every request but the first.
        assert_eq!(run.sleeps(), vec![60, 2, 120, 2, 2, 2]);
        assert_eq!(st.records.len(), 2);
        assert_eq!(
            st.errors,
            vec![FetchErrorRecord {
                source_ref: format!("{:064x}", 0),
                reason: "retry_exhausted_http_503".into(),
            }]
        );
        assert!(st.is_done(&format!("{:064x}", 0)) && st.complete);
        assert_eq!(
            fails.lines(),
            vec![
                "fail_class=http_503 phase=download count=3".to_owned(),
                "fail_class=retry_exhausted_http_503 phase=download count=1".to_owned(),
                "fail_host=mb-api.abuse.ch phase=download class=http_503".to_owned(),
            ]
        );
        // Transport errors are retried within the same cap.
        let run = Run::new();
        let t = || Err(HttpError::Transport(crate::http::TransportKind::Timeout, "t".into()));
        let http = scripted(vec![t(), t(), t()], ok(archive(&[Entry::Aes("x")])));
        let mut st = Run::state(2);
        assert_eq!(run.go(&http, &mut st).0, Ok(Outcome::Complete));
        assert_eq!(
            st.errors.first().map(|e| e.reason.as_str()),
            Some("retry_exhausted_transport_timeout")
        );
        assert_eq!(st.records.len(), 1);
        // A sample that recovers on its third try is stored.
        let run = Run::new();
        let http = scripted(vec![Ok(status(502)), Ok(status(502))], ok(archive(&[Entry::Aes("x")])));
        let mut st = Run::state(1);
        assert_eq!(run.go(&http, &mut st).0, Ok(Outcome::Complete));
        assert_eq!((st.records.len(), st.errors.len()), (1, 0));
    }

    #[test]
    fn five_bad_samples_in_a_row_stop_the_run() {
        let run = Run::new();
        // Four bad samples, one good one (which breaks the row), then bad samples until five in a row.
        let mut head: Vec<Result<HttpResponse, HttpError>> = (0..12).map(|_| Ok(status(500))).collect();
        head.push(Ok(ok(archive(&[Entry::Aes("x")]))));
        let http = scripted(head, status(500));
        let mut st = Run::state(12);
        let (out, fails) = run.go(&http, &mut st);
        assert_eq!(out, Err(MbError::TooManyFailures));
        assert_eq!(http.requests.lock().len(), 12 + 1 + 15);
        assert_eq!(st.done.len(), 10, "four exhausted, one stored, five exhausted");
        assert_eq!(st.records.len(), 1);
        assert_eq!(st.errors.len(), 9);
        assert!(st.errors.iter().all(|e| e.reason == "retry_exhausted_http_500"));
        assert!(!st.complete);
        assert_eq!(
            fails.lines().get(1).map(String::as_str),
            Some("fail_class=retry_exhausted_http_500 phase=download count=9")
        );
        // The state on disk holds the same, for the resume.
        let saved = run
            .meta
            .load_state(&Label::new("mb").unwrap(), &Label::new("corpus-20261208").unwrap())
            .unwrap();
        assert_eq!(saved.done.len(), 10);
        // Any other non-200 status still stops at once.
        let run = Run::new();
        let http = scripted(vec![], status(403));
        let mut st = Run::state(2);
        assert_eq!(run.go(&http, &mut st).0, Err(MbError::HttpStatus(403)));
        assert_eq!(http.requests.lock().len(), 1);
    }

    #[test]
    fn rate_limit_stops_at_once_without_retry() {
        let run = Run::new();
        let http = scripted(vec![Ok(ok(archive(&[Entry::Aes("x")])))], status(429));
        let mut st = Run::state(3);
        let (out, fails) = run.go(&http, &mut st);
        assert_eq!(out, Err(MbError::RateLimited));
        assert_eq!(out.unwrap_err().to_string(), "rate_limited");
        assert_eq!(http.requests.lock().len(), 2, "no retry after the 429");
        assert_eq!(
            run.sleeps(),
            vec![2],
            "no back-off: only the spacing before the second request"
        );
        assert_eq!(
            st.done.len(),
            1,
            "the rate-limited sample is not done: a later run resumes it"
        );
        assert_eq!(st.errors, vec![]);
        assert_eq!(
            fails.lines().first().map(String::as_str),
            Some("fail_class=http_429 phase=download count=1")
        );
        // The same in the metadata phase.
        let http = scripted(vec![], status(429));
        let mut fails = FailStats::default();
        let out = rt().block_on(collect_metadata(
            &http,
            &MbConfig::default(),
            &key_from(TEST_KEY),
            &Redactor::default(),
            &mut fails,
        ));
        assert_eq!(out, Err(MbError::RateLimited));
        assert_eq!(http.requests.lock().len(), 1);
    }

    #[test]
    fn resume_skips_exhausted_samples_and_counts_them() {
        let run = Run::new();
        let http = scripted(vec![Ok(status(503)), Ok(status(503)), Ok(status(503))], status(429));
        let mut st = Run::state(3);
        assert_eq!(run.go(&http, &mut st).0, Err(MbError::RateLimited));
        assert_eq!(st.errors.len(), 1);
        // The later run loads the state and never asks for the exhausted sample again.
        let mut st = run
            .meta
            .load_state(&Label::new("mb").unwrap(), &Label::new("corpus-20261208").unwrap())
            .unwrap();
        let http = MockHttp {
            default: Some(ok(archive(&[Entry::Aes("x")]))),
            ..MockHttp::default()
        };
        let (out, mut fails) = run.go(&http, &mut st);
        assert_eq!(out, Ok(Outcome::Complete));
        let asked = http.requests.lock().clone();
        assert_eq!(asked.len(), 2);
        assert!(
            asked.iter().all(|r| !r.contains(&format!("{:064x}", 0))),
            "the exhausted sample is skipped"
        );
        assert_eq!(st.records.len(), 2);
        // It stays countable.
        fails.note_recorded(&st.errors);
        assert_eq!(
            fails.lines(),
            vec!["fail_class=retry_exhausted_http_503 phase=recorded count=1".to_owned()]
        );
        // A recorded reason that is not a plain word is counted as `other`.
        let mut odd = FailStats::default();
        odd.note_recorded(&[FetchErrorRecord {
            source_ref: "x".into(),
            reason: "Not Plain".into(),
        }]);
        assert_eq!(odd.lines(), vec!["fail_class=other phase=recorded count=1".to_owned()]);
    }

    /// The shape `lib/capture.pl` keeps: printable ASCII, `key=value` tokens of its value alphabet, and no run
    /// of 20 or more letters and digits.
    fn capture_safe(line: &str) -> bool {
        let tokens_ok = line.split(' ').all(|t| {
            t.split_once('=').is_some_and(|(k, v)| {
                !k.is_empty()
                    && k.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
                    && v.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.:/,+@%-".contains(&b))
            })
        });
        let mut run = 0usize;
        let no_long_run = line.bytes().all(|b| {
            run = if b.is_ascii_alphanumeric() { run + 1 } else { 0 };
            run < 20
        });
        tokens_ok && no_long_run
    }

    #[test]
    fn failure_lines_count_every_class_and_stay_capture_safe() {
        let key = key_from(TEST_KEY);
        let redactor = Redactor::new(Some(key.bytes()));
        let dir = tempfile::tempdir().unwrap();
        let store = ObjectStore::new(dir.path().join("corpus"));
        let meta = Meta::new(dir.path().join("meta"));
        let json = HttpResponse {
            status: 200,
            content_type: Some("application/json".into()),
            body: br#"{"query_status":"file_not_found"}"#.to_vec(),
        };
        let unencrypted = ok(archive(&[Entry::Plain("x")]));
        let http = MockHttp {
            responses: Arc::new(Mutex::new(VecDeque::from(vec![
                Ok(json),
                Err(HttpError::Transport(crate::http::TransportKind::Timeout, "t".into())),
                Ok(HttpResponse {
                    status: 524,
                    content_type: None,
                    body: b"origin timeout".to_vec(),
                }),
                Ok(unencrypted),
                Err(HttpError::TooLarge(1)),
            ]))),
            default: Some(ok(archive(&[Entry::Aes("x")]))),
            ..MockHttp::default()
        };
        let time = FakeTime::at(NOON_2026_12_08);
        let mut st = FetchState {
            source: "mb".into(),
            snapshot: "u".into(),
            ..FetchState::default()
        };
        st.selection = selection(5);
        // The key in the endpoint path: only the host is ever kept.
        let cfg = MbConfig {
            api: format!("https://mb-api.abuse.ch/{TEST_KEY}/api/v1/"),
            ..MbConfig::default()
        };
        let mut stats = FailStats::default();
        let out = rt().block_on(download(
            &http,
            &key,
            &store,
            &meta,
            &mut st,
            &terms(),
            &cfg,
            &time,
            &redactor,
            &mut stats,
        ));
        assert_eq!(out, Ok(Outcome::Complete));
        let lines = stats.lines();
        assert_eq!(
            lines,
            vec![
                "fail_class=http_524 phase=download count=1".to_owned(),
                "fail_class=refused_json_file_not_found phase=download count=1".to_owned(),
                "fail_class=refused_too_large phase=download count=1".to_owned(),
                "fail_class=refused_unencrypted_member phase=download count=1".to_owned(),
                "fail_class=transport_timeout phase=download count=1".to_owned(),
                "fail_host=mb-api.abuse.ch phase=download class=refused_json_file_not_found".to_owned(),
            ]
        );
        assert_eq!(stats.total(), 5);
        for l in &lines {
            assert!(capture_safe(l), "{l}");
            assert!(!l.contains(TEST_KEY) && !l.contains("abuse.ch/"), "{l}");
        }
        // A host that is not a plain name, or that carries the key, is printed as `invalid`.
        assert_eq!(host_of("not a url", &redactor), "invalid");
        assert_eq!(
            host_of(
                &format!("https://{}.example/", TEST_KEY.to_ascii_lowercase()),
                &redactor
            ),
            "invalid"
        );
        assert_eq!(
            host_of("https://MB-API.abuse.ch:443/x?k=v", &redactor),
            "mb-api.abuse.ch"
        );
        // The number of class lines is bounded.
        let mut many = FailStats::default();
        for s in 500..600u16 {
            many.note(Phase::Download, &format!("http_{s}"), "https://h.example/", &redactor);
        }
        let lines = many.lines();
        assert_eq!(lines.len(), MAX_CLASS_LINES + 2);
        assert_eq!(
            lines.get(MAX_CLASS_LINES).map(String::as_str),
            Some("fail_class=more phase=all count=68")
        );
    }

    #[test]
    fn metadata_failures_are_counted() {
        let key = key_from(TEST_KEY);
        let http = MockHttp {
            default: Some(HttpResponse {
                status: 503,
                content_type: None,
                body: vec![],
            }),
            ..MockHttp::default()
        };
        let mut stats = FailStats::default();
        let out = rt().block_on(collect_metadata(
            &http,
            &MbConfig::default(),
            &key,
            &Redactor::default(),
            &mut stats,
        ));
        assert_eq!(out, Err(MbError::HttpStatus(503)));
        assert_eq!(
            stats.lines(),
            vec![
                "fail_class=http_503 phase=metadata count=1".to_owned(),
                "fail_host=mb-api.abuse.ch phase=metadata class=http_503".to_owned(),
            ]
        );
        let http = MockHttp::default();
        let mut stats = FailStats::default();
        let out = rt().block_on(collect_metadata(
            &http,
            &MbConfig::default(),
            &key,
            &Redactor::default(),
            &mut stats,
        ));
        assert_eq!(out, Err(MbError::Transport));
        assert_eq!(
            stats.lines().first().map(String::as_str),
            Some("fail_class=transport_connect phase=metadata count=1")
        );
    }

    #[test]
    fn selection_applies_window_quota_and_family_cap() {
        let mk = |i: u32, ty: &str, sig: &str, day: &str| Candidate {
            sha256: Id::new(format!("{i:064x}")).unwrap(),
            file_type: Some(Label::new(ty).unwrap()),
            signature: Some(Name::new(sig).unwrap()),
            tags: vec![],
            first_seen: Some(Timestamp::new(format!("{day}T00:00:00Z")).unwrap()),
        };
        let mut cands: Vec<Candidate> = (0..400).map(|i| mk(i, "elf", "Mirai", "2026-11-01")).collect();
        cands.push(mk(9999, "elf", "Gafgyt", "2026-11-02"));
        cands.push(mk(9998, "elf", "Old", "2024-01-01"));
        cands.push(mk(9997, "sh", "Mirai", "2026-11-03"));
        let sel = select(cands, &MbConfig::default(), NOON_2026_12_08);
        let mirai_elf = sel
            .iter()
            .filter(|s| s.family.as_str() == "mirai" && s.platform == Platform::Linux)
            .count();
        // 15% of the ELF quota of 2 000 is 300, plus the one shell sample.
        assert_eq!(mirai_elf, 301);
        assert!(sel.iter().any(|s| s.family.as_str() == "gafgyt"));
        assert!(
            !sel.iter().any(|s| s.family.as_str() == "old"),
            "outside the 365-day window"
        );
        // Newest first inside a bucket.
        assert_eq!(sel.first().map(|s| s.family.as_str()), Some("gafgyt"));
        // Trial: one per type.
        let trial = MbConfig {
            per_type_limit: Some(1),
            ..MbConfig::default()
        };
        let cands: Vec<Candidate> = (0..10).map(|i| mk(i, "elf", "Mirai", "2026-11-01")).collect();
        assert_eq!(select(cands, &trial, NOON_2026_12_08).len(), 1);
    }

    #[test]
    fn metadata_maps_source_strings() {
        let body = br#"{"query_status":"ok","data":[{"sha256_hash":"AB00000000000000000000000000000000000000000000000000000000000000",
            "file_type":"elf","signature":"Mirai <script>","tags":["Mirai","x y"],"first_seen":"2026-11-30 12:00:00"}]}"#;
        let c = parse_metadata(&ok(body.to_vec())).unwrap();
        let c = c.first().unwrap();
        assert_eq!(c.sha256.as_str().get(..2), Some("ab"));
        assert_eq!(c.signature.as_ref().unwrap().as_str(), "invalid");
        assert_eq!(
            c.tags.iter().map(Label::as_str).collect::<Vec<_>>(),
            vec!["mirai", "invalid"]
        );
        assert_eq!(c.first_seen.as_ref().unwrap().as_str(), "2026-11-30T12:00:00Z");
        let err = br#"{"query_status":"unknown_auth_key"}"#;
        assert!(matches!(
            parse_metadata(&ok(err.to_vec())),
            Err(MbError::QueryStatus(_))
        ));
    }
}
