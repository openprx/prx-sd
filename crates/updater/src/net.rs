//! Fetching manifests, signature files and assets (P007-update-format 4.1,
//! 4.2 and 6.11).
//!
//! The client follows redirects itself (at most 5), each to `https` (or to
//! loopback `http` for a loopback or explicitly plain-HTTP mirror), never
//! with user information; it sends no credentials, cookies or authorisation
//! headers. The tag of a publication is taken from the first redirect of
//! the manifest request, and the signature file is fetched from that tag.
//! Every body is read under a cap.

use std::io::Write;
use std::net::IpAddr;
use std::time::Duration;

use reqwest::Url;

use crate::grammar::{Semver, is_tag};
use crate::{SetKind, UpdateError};

/// The default source.
pub const GITHUB_BASE: &str = "https://github.com/openprx/prx-sd-signatures";

const MAX_REDIRECTS: usize = 5;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const BASE_TIMEOUT: Duration = Duration::from_secs(60);
/// Bytes per second assumed for the whole-request timeout.
const MIN_RATE: u64 = 64 * 1024;

/// Where sets come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateSource {
    /// GitHub Releases of `openprx/prx-sd-signatures` (4.1).
    GitHub,
    /// A mirror base URL (4.2). `https`, or `http` when the host is a
    /// loopback address or `allow_plain_http` is set by the operator.
    Mirror { base: String, allow_plain_http: bool },
}

/// The client's own version and user agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientInfo {
    pub version: Semver,
}

/// A fetched manifest and the tag of its publication.
#[derive(Debug, Clone)]
pub struct FetchedManifest {
    pub tag: String,
    pub bytes: Vec<u8>,
}

/// Why a fetch failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchError {
    /// HTTP 404.
    NotFound,
    /// The body (or its declared length) is over the cap.
    TooLarge,
    /// Anything else, with a short fixed description.
    Network(String),
}

impl FetchError {
    pub fn into_update_error(self) -> UpdateError {
        match self {
            Self::NotFound => UpdateError::network("not found"),
            Self::TooLarge => UpdateError::network("response over its size cap"),
            Self::Network(m) => UpdateError::network(&m),
        }
    }
}

fn is_loopback_host(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    let bare = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    bare.eq_ignore_ascii_case("localhost") || bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// When plain `http` is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlainHttp {
    /// Never (the default source, or an `https` mirror).
    Never,
    /// To loopback hosts only (a loopback mirror).
    Loopback,
    /// The operator allowed a plain-HTTP mirror explicitly.
    Explicit,
}

/// The URLs of a source.
#[derive(Debug, Clone)]
struct Layout {
    base: Url,
    github: bool,
    plain_http: PlainHttp,
}

impl Layout {
    fn new(src: &UpdateSource) -> Result<Self, UpdateError> {
        let (text, github, explicit) = match src {
            UpdateSource::GitHub => (GITHUB_BASE, true, false),
            UpdateSource::Mirror { base, allow_plain_http } => (base.as_str(), false, *allow_plain_http),
        };
        let base = Url::parse(text.trim_end_matches('/')).map_err(|_| UpdateError::network("invalid source URL"))?;
        if !base.username().is_empty() || base.password().is_some() || base.query().is_some() {
            return Err(UpdateError::network("source URL carries credentials or a query"));
        }
        let plain_http = match base.scheme() {
            "https" => PlainHttp::Never,
            "http" if !github && explicit => PlainHttp::Explicit,
            "http" if !github && is_loopback_host(&base) => PlainHttp::Loopback,
            _ => return Err(UpdateError::network("source URL must be https")),
        };
        Ok(Self {
            base,
            github,
            plain_http,
        })
    }

    fn join(&self, rest: &str) -> Result<Url, UpdateError> {
        Url::parse(&format!("{}/{rest}", self.base.as_str().trim_end_matches('/')))
            .map_err(|_| UpdateError::network("invalid URL"))
    }

    fn manifest(&self, kind: SetKind) -> Result<Url, UpdateError> {
        if self.github {
            self.join(&format!("releases/latest/download/{kind}.manifest.json"))
        } else {
            self.join(&format!("v1/{kind}.manifest.json"))
        }
    }

    fn tagged_manifest(&self, kind: SetKind, tag: &str) -> Result<Url, UpdateError> {
        if self.github {
            self.join(&format!("releases/download/{tag}/{kind}.manifest.json"))
        } else {
            self.join(&format!("v1/tags/{tag}/{kind}.manifest.json"))
        }
    }

    fn signature(&self, kind: SetKind, tag: &str) -> Result<Url, UpdateError> {
        if self.github {
            self.join(&format!("releases/download/{tag}/{kind}.manifest.json.sig"))
        } else {
            self.join(&format!("v1/tags/{tag}/{kind}.manifest.json.sig"))
        }
    }

    fn asset(&self, tag: &str, name: &str) -> Result<Url, UpdateError> {
        if self.github {
            self.join(&format!("releases/download/{tag}/{name}"))
        } else {
            self.join(&format!("v1/assets/{tag}/{name}"))
        }
    }

    /// The tag named by the first redirect of a manifest request, which
    /// must be exactly the tagged manifest URL of this source.
    fn tag_of_redirect(&self, kind: SetKind, target: &Url) -> Option<String> {
        let prefix = if self.github {
            self.join("releases/download/").ok()?
        } else {
            self.join("v1/tags/").ok()?
        };
        let rest = target.as_str().strip_prefix(prefix.as_str())?;
        let (tag, file) = rest.split_once('/')?;
        if !is_tag(tag) || file != format!("{kind}.manifest.json") {
            return None;
        }
        let expected = self.tagged_manifest(kind, tag).ok()?;
        (expected == *target).then(|| tag.to_string())
    }

    fn redirect_allowed(&self, url: &Url) -> bool {
        let scheme_ok = match url.scheme() {
            "https" => true,
            "http" => match self.plain_http {
                PlainHttp::Never => false,
                PlainHttp::Loopback => is_loopback_host(url),
                PlainHttp::Explicit => true,
            },
            _ => false,
        };
        scheme_ok && url.username().is_empty() && url.password().is_none() && url.host().is_some()
    }
}

/// The HTTP side of one run. Blocking: it owns a private current-thread
/// runtime, so it must not be used from inside an async runtime (callers
/// use `spawn_blocking`).
pub struct Fetcher {
    layout: Layout,
    client: reqwest::Client,
    runtime: tokio::runtime::Runtime,
}

/// The outcome of one capped GET.
struct Got {
    first_redirect: Option<Url>,
    len: u64,
}

impl Fetcher {
    /// `extra_root` is a PEM root added to the built-in roots; only the
    /// `test-hooks` build passes one (a loopback TLS mirror in tests).
    pub fn new(src: &UpdateSource, info: &ClientInfo, extra_root: Option<&[u8]>) -> Result<Self, UpdateError> {
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err(UpdateError::io_msg(
                "the update client must not run inside an async runtime",
            ));
        }
        let layout = Layout::new(src)?;
        let mut builder = reqwest::Client::builder();
        if let Some(pem) = extra_root {
            let root = reqwest::Certificate::from_pem(pem).map_err(|_| UpdateError::network("invalid test root"))?;
            builder = builder.add_root_certificate(root);
        }
        let client = builder
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(IDLE_TIMEOUT)
            .user_agent(format!("prx-sd/{}", info.version))
            .referer(false)
            .build()
            .map_err(|_| UpdateError::network("HTTP client unavailable"))?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| UpdateError::io(&e))?;
        Ok(Self {
            layout,
            client,
            runtime,
        })
    }

    /// Fetches the manifest of `kind` (cap `cap`) and the tag of its
    /// publication.
    pub fn manifest(&self, kind: SetKind, cap: u64) -> Result<FetchedManifest, FetchError> {
        let url = self
            .layout
            .manifest(kind)
            .map_err(|_| FetchError::Network("invalid URL".into()))?;
        let mut bytes = Vec::new();
        let got = self.get(url, cap, &mut bytes, &mut |_| {})?;
        let tag = got
            .first_redirect
            .as_ref()
            .and_then(|target| self.layout.tag_of_redirect(kind, target))
            .ok_or_else(|| FetchError::Network("source did not redirect to a tagged manifest".into()))?;
        Ok(FetchedManifest { tag, bytes })
    }

    /// Fetches the signature file of `kind` from `tag` (cap `cap`).
    pub fn signature(&self, kind: SetKind, tag: &str, cap: u64) -> Result<Vec<u8>, FetchError> {
        let url = self
            .layout
            .signature(kind, tag)
            .map_err(|_| FetchError::Network("invalid URL".into()))?;
        let mut bytes = Vec::new();
        self.get(url, cap, &mut bytes, &mut |_| {})?;
        Ok(bytes)
    }

    /// Streams the asset `name` of `tag` into `sink`, at most `cap` bytes;
    /// returns the number of bytes received.
    pub fn asset(
        &self,
        tag: &str,
        name: &str,
        cap: u64,
        sink: &mut dyn Write,
        progress: &mut dyn FnMut(u64),
    ) -> Result<u64, FetchError> {
        let url = self
            .layout
            .asset(tag, name)
            .map_err(|_| FetchError::Network("invalid URL".into()))?;
        Ok(self.get(url, cap, sink, progress)?.len)
    }

    fn get(&self, url: Url, cap: u64, sink: &mut dyn Write, progress: &mut dyn FnMut(u64)) -> Result<Got, FetchError> {
        let timeout = BASE_TIMEOUT.saturating_add(Duration::from_secs(cap / MIN_RATE));
        self.runtime.block_on(async {
            let mut url = url;
            let mut first_redirect = None;
            for hop in 0..=MAX_REDIRECTS {
                let response = self
                    .client
                    .get(url.clone())
                    .timeout(timeout)
                    .send()
                    .await
                    .map_err(|e| FetchError::Network(describe(&e)))?;
                let status = response.status();
                if status.is_redirection() {
                    if hop == MAX_REDIRECTS {
                        return Err(FetchError::Network("too many redirects".into()));
                    }
                    let location = response
                        .headers()
                        .get(reqwest::header::LOCATION)
                        .and_then(|v| v.to_str().ok())
                        .ok_or_else(|| FetchError::Network("redirect without location".into()))?;
                    let next = url
                        .join(location)
                        .map_err(|_| FetchError::Network("invalid redirect".into()))?;
                    if !self.layout.redirect_allowed(&next) {
                        return Err(FetchError::Network("redirect refused".into()));
                    }
                    if first_redirect.is_none() {
                        first_redirect = Some(next.clone());
                    }
                    url = next;
                    continue;
                }
                if status == reqwest::StatusCode::NOT_FOUND {
                    return Err(FetchError::NotFound);
                }
                if status != reqwest::StatusCode::OK {
                    return Err(FetchError::Network(format!("HTTP {}", status.as_u16())));
                }
                if response.content_length().is_some_and(|n| n > cap) {
                    return Err(FetchError::TooLarge);
                }
                let mut response = response;
                let mut len: u64 = 0;
                while let Some(chunk) = response.chunk().await.map_err(|e| FetchError::Network(describe(&e)))? {
                    len = len.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
                    if len > cap {
                        return Err(FetchError::TooLarge);
                    }
                    sink.write_all(&chunk)
                        .map_err(|_| FetchError::Network("local write failed".into()))?;
                    progress(len);
                }
                return Ok(Got { first_redirect, len });
            }
            Err(FetchError::Network("too many redirects".into()))
        })
    }
}

fn describe(err: &reqwest::Error) -> String {
    if err.is_timeout() {
        "timed out".into()
    } else if err.is_connect() {
        "connection failed".into()
    } else if err.is_body() || err.is_decode() {
        "body read failed".into()
    } else {
        "request failed".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn github_tag_is_taken_only_from_the_exact_tagged_url() {
        let l = Layout::new(&UpdateSource::GitHub).unwrap();
        let ok = Url::parse(
            "https://github.com/openprx/prx-sd-signatures/releases/download/r20261208120312/signatures.manifest.json",
        )
        .unwrap();
        assert_eq!(
            l.tag_of_redirect(SetKind::Signatures, &ok).as_deref(),
            Some("r20261208120312")
        );
        for bad in [
            "https://github.com/other/repo/releases/download/r20261208120312/signatures.manifest.json",
            "https://github.com/openprx/prx-sd-signatures/releases/download/v1/signatures.manifest.json",
            "https://github.com/openprx/prx-sd-signatures/releases/download/r20261208120312/models.manifest.json",
            "https://github.com/openprx/prx-sd-signatures/releases/download/r20261208120312/signatures.manifest.json?x=1",
        ] {
            assert_eq!(
                l.tag_of_redirect(SetKind::Signatures, &Url::parse(bad).unwrap()),
                None,
                "{bad}"
            );
        }
    }

    #[test]
    fn source_scheme_rules() {
        assert!(
            Layout::new(&UpdateSource::Mirror {
                base: "http://127.0.0.1:8080".into(),
                allow_plain_http: false
            })
            .is_ok()
        );
        assert!(
            Layout::new(&UpdateSource::Mirror {
                base: "http://mirror.example".into(),
                allow_plain_http: false
            })
            .is_err()
        );
        assert!(
            Layout::new(&UpdateSource::Mirror {
                base: "http://mirror.example".into(),
                allow_plain_http: true
            })
            .is_ok()
        );
        assert!(
            Layout::new(&UpdateSource::Mirror {
                base: "https://user:pw@mirror.example".into(),
                allow_plain_http: false
            })
            .is_err()
        );
        let gh = Layout::new(&UpdateSource::GitHub).unwrap();
        assert!(!gh.redirect_allowed(&Url::parse("http://127.0.0.1/x").unwrap()));
        assert!(gh.redirect_allowed(&Url::parse("https://objects.example/x").unwrap()));
        assert!(!gh.redirect_allowed(&Url::parse("https://u:p@objects.example/x").unwrap()));
    }
}
