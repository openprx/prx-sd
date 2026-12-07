//! Objective-See (`os`, design 6.2): the ZIPs of `objective-see/Malware` at a pinned commit.
//!
//! The archives are listed through the GitHub tree API (JSON) and fetched file by file over HTTPS. No `git`, no
//! tarball, so no inflate or tar code. A Git LFS pointer is followed to the LFS media host and the bytes are
//! checked against the pointer's oid.

use std::time::Duration;

use detection_bench_schema::canonical::sha256_hex;
use detection_bench_schema::enums::Platform;
use detection_bench_schema::forms::{Commit, Label, Lineage};
use detection_bench_schema::manifest::Terms;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;

use crate::env::{Clock, Sleeper};
use crate::http::Http;
use crate::mb::record_for;
use crate::redact::Redactor;
use crate::store::{FetchErrorRecord, FetchState, Meta, ObjectStore, Selected};
use crate::walker;

/// The repository, fixed.
pub const REPO: &str = "objective-see/Malware";

/// Endpoints, replaced in tests.
#[derive(Debug, Clone)]
pub struct OsConfig {
    pub api: String,
    pub raw: String,
    pub media: String,
    pub body_cap: u64,
    pub spacing: Duration,
    pub max_objects: Option<usize>,
}

impl Default for OsConfig {
    fn default() -> Self {
        Self {
            api: "https://api.github.com".to_owned(),
            raw: "https://raw.githubusercontent.com".to_owned(),
            media: "https://media.githubusercontent.com/media".to_owned(),
            body_cap: 256 << 20,
            spacing: Duration::from_secs(1),
            max_objects: None,
        }
    }
}

/// Why an `os` fetch stopped.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OsError {
    #[error("tree_unavailable")]
    Tree,
    #[error("tree_truncated")]
    Truncated,
    #[error("store: {0}")]
    Store(String),
}

#[derive(Deserialize)]
struct Tree {
    tree: Vec<TreeEntry>,
    #[serde(default)]
    truncated: bool,
}

#[derive(Deserialize)]
struct TreeEntry {
    path: String,
    #[serde(rename = "type")]
    kind: String,
}

/// Path bytes kept literally in a URL; everything else is percent-encoded.
const PATH: &AsciiSet = &NON_ALPHANUMERIC.remove(b'/').remove(b'-').remove(b'_').remove(b'.');

/// A repository path the fetcher accepts: relative, ending in `.zip`, without `..`, empty or hidden parts.
fn path_ok(p: &str) -> bool {
    p.len() <= 512
        && std::path::Path::new(p).extension().is_some_and(|e| e == "zip")
        && !p.starts_with('/')
        && p.split('/')
            .all(|seg| !seg.is_empty() && seg != ".." && seg != "." && !seg.contains(['\\', '\0']))
}

/// Lists the selection from the tree at `commit`.
pub async fn list<H: Http>(http: &H, cfg: &OsConfig, commit: &Commit) -> Result<Vec<Selected>, OsError> {
    let url = format!("{}/repos/{REPO}/git/trees/{commit}?recursive=1", cfg.api);
    let resp = http.get(&url, None, 64 << 20).await.map_err(|_| OsError::Tree)?;
    if resp.status != 200 {
        return Err(OsError::Tree);
    }
    let tree: Tree = serde_json::from_slice(&resp.body).map_err(|_| OsError::Tree)?;
    if tree.truncated {
        return Err(OsError::Truncated);
    }
    let mut out: Vec<Selected> = tree
        .tree
        .into_iter()
        .filter(|e| e.kind == "blob" && path_ok(&e.path))
        .map(|e| {
            let base = e
                .path
                .rsplit('/')
                .next()
                .unwrap_or("")
                .trim_end_matches(".zip")
                .to_ascii_lowercase();
            Selected {
                family: Label::from_source(&base),
                source_ref: e.path,
                file_type: None,
                signature: None,
                tags: Vec::new(),
                first_seen: None,
                platform: Platform::Macos,
            }
        })
        .collect();
    out.sort_by(|a, b| a.source_ref.cmp(&b.source_ref));
    if let Some(max) = cfg.max_objects {
        out.truncate(max);
    }
    Ok(out)
}

/// Parses a Git LFS pointer: returns the oid (64 hex) and size.
fn lfs_pointer(body: &[u8]) -> Option<(String, u64)> {
    let text = std::str::from_utf8(body).ok()?;
    if !text.starts_with("version https://git-lfs.github.com/spec/v1\n") || body.len() > 1024 {
        return None;
    }
    let oid = text
        .lines()
        .find_map(|l| l.strip_prefix("oid sha256:"))?
        .trim()
        .to_owned();
    let size = text
        .lines()
        .find_map(|l| l.strip_prefix("size "))?
        .trim()
        .parse()
        .ok()?;
    (oid.len() == 64 && oid.bytes().all(|b| b.is_ascii_hexdigit())).then_some((oid.to_ascii_lowercase(), size))
}

async fn fetch_one<H: Http>(
    http: &H,
    cfg: &OsConfig,
    commit: &Commit,
    path: &str,
    r: &Redactor,
) -> Result<Vec<u8>, &'static str> {
    let enc = utf8_percent_encode(path, PATH).to_string();
    let url = format!("{}/{REPO}/{commit}/{enc}", cfg.raw);
    let resp = http.get(&url, None, cfg.body_cap).await.map_err(|e| {
        tracing::warn!(url = %r.url(&url), error = %r.text(&e.to_string()), "raw fetch failed");
        "transport"
    })?;
    if resp.status != 200 {
        return Err("http_status");
    }
    let Some((oid, size)) = lfs_pointer(&resp.body) else {
        return Ok(resp.body);
    };
    let media = format!("{}/{REPO}/{commit}/{enc}", cfg.media);
    let resp = http.get(&media, None, cfg.body_cap).await.map_err(|_| "transport")?;
    if resp.status != 200 {
        return Err("http_status");
    }
    if resp.body.len() as u64 != size || sha256_hex(&resp.body) != oid {
        return Err("lfs_mismatch");
    }
    Ok(resp.body)
}

/// Downloads every pending archive, checks it with the walker (encryption required, AES not required), and
/// stores what passes.
#[allow(clippy::too_many_arguments)]
pub async fn download<H: Http, T: Clock + Sleeper>(
    http: &H,
    store: &ObjectStore,
    meta: &Meta,
    state: &mut FetchState,
    terms: &Terms,
    commit: &Commit,
    cfg: &OsConfig,
    time: &T,
    redactor: &Redactor,
) -> Result<(), OsError> {
    let source = Label::new(state.source.as_str()).map_err(|_| OsError::Store("source".to_owned()))?;
    let pending: Vec<Selected> = state
        .selection
        .iter()
        .filter(|s| !state.is_done(&s.source_ref))
        .cloned()
        .collect();
    for (i, sel) in pending.iter().enumerate() {
        if i > 0 {
            time.sleep(cfg.spacing).await;
        }
        let refused = match fetch_one(http, cfg, commit, &sel.source_ref, redactor).await {
            Err(reason) => Some(reason),
            Ok(bytes) => {
                if let Err(e) = walker::walk(&bytes, false) {
                    Some(e.reason())
                } else {
                    let delivered = store.put(&bytes, true).map_err(|e| OsError::Store(e.to_string()))?;
                    let src_ref = Lineage::encode(format!("os@{commit}:{}", sel.source_ref).as_bytes())
                        .map_err(|_| OsError::Store("ref".to_owned()))?;
                    state
                        .records
                        .push(record_for(sel, &delivered, &source, terms, src_ref, time.now_unix()));
                    None
                }
            }
        };
        if let Some(reason) = refused {
            state.errors.push(FetchErrorRecord {
                source_ref: sel.source_ref.clone(),
                reason: reason.to_owned(),
            });
        }
        state.done.push(sel.source_ref.clone());
        meta.save_state(state).map_err(|e| OsError::Store(e.to_string()))?;
    }
    state.complete = true;
    meta.save_state(state).map_err(|e| OsError::Store(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::fake::FakeTime;
    use crate::mb::tests::{MockHttp, ok, rt, terms};
    use crate::walker::fixtures::{Entry, archive};

    #[test]
    fn os_lists_zips_and_follows_lfs() {
        let commit = Commit::new("c".repeat(40)).unwrap();
        let tree = br#"{"truncated":false,"tree":[{"path":"Rootkits/Bad.zip","type":"blob"},{"path":"README.md","type":"blob"},
            {"path":"../x.zip","type":"blob"},{"path":"OSX.Dok.zip","type":"blob"}]}"#;
        let z = archive(&[Entry::ZipCrypto("dok")]);
        let pointer = format!(
            "version https://git-lfs.github.com/spec/v1\noid sha256:{}\nsize {}\n",
            sha256_hex(&z),
            z.len()
        );
        let http = MockHttp::default();
        http.responses.lock().extend([
            Ok(ok(tree.to_vec())),
            Ok(ok(pointer.into_bytes())),
            Ok(ok(z)),
            Ok(ok(archive(&[Entry::Plain("bad")]))),
        ]);
        let cfg = OsConfig::default();
        let sel = rt().block_on(list(&http, &cfg, &commit)).unwrap();
        assert_eq!(
            sel.iter().map(|s| s.source_ref.as_str()).collect::<Vec<_>>(),
            vec!["OSX.Dok.zip", "Rootkits/Bad.zip"]
        );
        assert_eq!(sel.first().unwrap().family.as_str(), "osx.dok");
        let dir = tempfile::tempdir().unwrap();
        let store = ObjectStore::new(dir.path().join("corpus"));
        let meta = Meta::new(dir.path().join("meta"));
        let mut st = FetchState {
            source: "os".into(),
            snapshot: "s".into(),
            selection: sel,
            ..FetchState::default()
        };
        let time = FakeTime::at(1_796_731_200);
        rt().block_on(download(
            &http,
            &store,
            &meta,
            &mut st,
            &terms(),
            &commit,
            &cfg,
            &time,
            &Redactor::default(),
        ))
        .unwrap();
        assert_eq!(st.records.len(), 1);
        assert_eq!(st.errors.first().map(|e| e.reason.as_str()), Some("unencrypted_member"));
        assert!(
            http.requests
                .lock()
                .iter()
                .any(|r| r.contains("media.githubusercontent.com"))
        );
        assert!(st.complete);
    }
}
