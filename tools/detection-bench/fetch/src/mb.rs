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

/// Download limits (6.2 step 3).
#[derive(Debug, Clone)]
pub struct MbConfig {
    pub api: String,
    pub daily_cap: u64,
    pub spacing: Duration,
    pub backoff_start: Duration,
    pub backoff_max: Duration,
    pub max_failures: u32,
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
            max_failures: 5,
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
    #[error("transport")]
    Transport,
    #[error("store: {0}")]
    Store(String),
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
) -> Result<Vec<Candidate>, MbError> {
    let resp = http.post_form(&cfg.api, form, Some(key), 64 << 20).await.map_err(|e| {
        tracing::warn!(url = %redactor.url(&cfg.api), error = %redactor.text(&e.to_string()), "metadata request failed");
        MbError::Transport
    })?;
    tracing::info!(url = %redactor.url(&cfg.api), status = resp.status, "metadata response");
    parse_metadata(&resp)
}

/// Collects candidates: `get_file_type` per plan type, `get_siginfo` for the largest Linux and macOS
/// families, and `get_recent`.
pub async fn collect_metadata<H: Http>(
    http: &H,
    cfg: &MbConfig,
    key: &AuthKey,
    redactor: &Redactor,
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

/// What one `get_file` request produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileOutcome {
    /// Bytes that passed the walker.
    Archive(Vec<u8>),
    /// A refusal recorded as `fetch_error` with this reason.
    Refused(&'static str),
    /// A retryable failure (429, 5xx, transport).
    Retry,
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
            FileOutcome::Retry
        }
        Ok(r) if r.status == 429 || r.status >= 500 => {
            tracing::warn!(%url, status = r.status, "get_file retryable status");
            FileOutcome::Retry
        }
        Ok(r) if r.status != 200 => {
            tracing::warn!(%url, status = r.status, body = %redactor.body_excerpt(&r.body), "get_file refused");
            FileOutcome::Fatal(r.status)
        }
        Ok(r) if r.looks_like_json() => {
            tracing::info!(%url, body = %redactor.body_excerpt(&r.body), "get_file returned JSON");
            FileOutcome::Refused("json_body")
        }
        Ok(r) => match walker::walk(&r.body, true) {
            Ok(_) => FileOutcome::Archive(r.body),
            Err(e) => {
                tracing::info!(%url, reason = e.reason(), "get_file archive refused by the walker");
                FileOutcome::Refused(e.reason())
            }
        },
    }
}

/// The download loop of 6.2 step 3.
///
/// At most `daily_cap` requests per UTC day, `spacing` between requests, back-off from `backoff_start` doubling
/// to `backoff_max` on 429, 5xx and transport errors, stop after `max_failures` consecutive failures. The state
/// is saved after every object.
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
) -> Result<Outcome, MbError> {
    let source = Label::new(state.source.as_str()).map_err(|_| MbError::Store("source".to_owned()))?;
    let save = |st: &FetchState| meta.save_state(st).map_err(|e| MbError::Store(e.to_string()));
    let mut failures = 0u32;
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
            FileOutcome::Retry => {
                failures += 1;
                if failures >= cfg.max_failures {
                    save(state)?;
                    return Err(MbError::TooManyFailures);
                }
                let factor = 1u32.checked_shl(failures - 1).unwrap_or(u32::MAX);
                time.sleep(cfg.backoff_start.saturating_mul(factor).min(cfg.backoff_max))
                    .await;
                continue;
            }
            FileOutcome::Fatal(status) => {
                save(state)?;
                return Err(MbError::HttpStatus(status));
            }
            FileOutcome::Refused(reason) => {
                state.errors.push(FetchErrorRecord {
                    source_ref: sel.source_ref.clone(),
                    reason: reason.to_owned(),
                });
            }
            FileOutcome::Archive(bytes) => {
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
        failures = 0;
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
                self.default
                    .clone()
                    .ok_or_else(|| HttpError::Transport("no scripted response".to_owned()))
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
        ));
        assert_eq!(out, Ok(Outcome::Complete));
        assert_eq!(st.records.len(), 0);
        assert_eq!(st.errors.first().map(|e| e.reason.as_str()), Some("json_body"));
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
        ))
        .unwrap();
        assert_eq!(st.errors.first().map(|e| e.reason.as_str()), Some("unencrypted_member"));
        assert!(!dir.path().join("corpus/objects").exists());
    }

    #[test]
    fn backoff_doubles_and_stops_after_five_failures() {
        let dir = tempfile::tempdir().unwrap();
        let store = ObjectStore::new(dir.path().join("corpus"));
        let meta = Meta::new(dir.path().join("meta"));
        let busy = HttpResponse {
            status: 429,
            content_type: None,
            body: vec![],
        };
        let http = MockHttp {
            default: Some(busy),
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
        ));
        assert_eq!(out, Err(MbError::TooManyFailures));
        let s: Vec<u64> = time.sleeps.lock().iter().map(Duration::as_secs).collect();
        assert_eq!(s, vec![60, 2, 120, 2, 240, 2, 480, 2]);
        // A 403 stops at once.
        let http = MockHttp {
            default: Some(HttpResponse {
                status: 403,
                content_type: None,
                body: vec![],
            }),
            ..MockHttp::default()
        };
        let mut st = FetchState {
            source: "mb".into(),
            snapshot: "t".into(),
            ..FetchState::default()
        };
        st.selection = selection(2);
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
        ));
        assert_eq!(out, Err(MbError::HttpStatus(403)));
        assert_eq!(http.requests.lock().len(), 1);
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
