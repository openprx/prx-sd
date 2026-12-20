//! Fetching manifests, signature files and assets (P007-update-format 4.1,
//! 4.2 and 6.11).
//!
//! The client follows redirects itself (at most 5), each to `https` (or to
//! loopback `http` for a loopback or explicitly plain-HTTP mirror), never
//! with user information; it sends no credentials, cookies or authorisation
//! headers. The tag of a publication is taken from the first redirect of
//! the manifest request, and the signature file is fetched from that tag.
//! Every body is read under a cap.

use std::io::{Read as _, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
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
    /// An offline local directory containing a signed mirror layout (`v1/` or
    /// flat tag/manifest/sig/asset files). Subject to identical signature,
    /// manifest, index, and asset verification as network sources.
    Directory { root: PathBuf },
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
            UpdateSource::Directory { .. } => {
                return Err(UpdateError::network("directory source does not use HTTP layout"));
            }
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

/// Transport backend of [`Fetcher`].
enum FetcherKind {
    Http {
        layout: Layout,
        client: reqwest::Client,
        runtime: tokio::runtime::Runtime,
    },
    Directory {
        root: PathBuf,
    },
}

/// The transport side of one update run (HTTP or offline directory).
pub struct Fetcher {
    inner: FetcherKind,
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
        if let UpdateSource::Directory { root } = src {
            let meta = std::fs::symlink_metadata(root)
                .map_err(|_| UpdateError::network("offline source directory not readable"))?;
            if !meta.file_type().is_dir() {
                return Err(UpdateError::network("offline source is not a directory"));
            }
            return Ok(Self {
                inner: FetcherKind::Directory { root: root.clone() },
            });
        }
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
            inner: FetcherKind::Http {
                layout,
                client,
                runtime,
            },
        })
    }

    /// Fetches the manifest of `kind` (cap `cap`) and the tag of its
    /// publication.
    pub fn manifest(&self, kind: SetKind, cap: u64) -> Result<FetchedManifest, FetchError> {
        match &self.inner {
            FetcherKind::Http { layout, .. } => {
                let url = layout
                    .manifest(kind)
                    .map_err(|_| FetchError::Network("invalid URL".into()))?;
                let mut bytes = Vec::new();
                let got = self.get(url, cap, &mut bytes, &mut |_| {})?;
                let tag = got
                    .first_redirect
                    .as_ref()
                    .and_then(|target| layout.tag_of_redirect(kind, target))
                    .ok_or_else(|| FetchError::Network("source did not redirect to a tagged manifest".into()))?;
                Ok(FetchedManifest { tag, bytes })
            }
            FetcherKind::Directory { root } => read_dir_manifest(root, kind, cap),
        }
    }

    /// Fetches the signature file of `kind` from `tag` (cap `cap`).
    pub fn signature(&self, kind: SetKind, tag: &str, cap: u64) -> Result<Vec<u8>, FetchError> {
        match &self.inner {
            FetcherKind::Http { layout, .. } => {
                let url = layout
                    .signature(kind, tag)
                    .map_err(|_| FetchError::Network("invalid URL".into()))?;
                let mut bytes = Vec::new();
                self.get(url, cap, &mut bytes, &mut |_| {})?;
                Ok(bytes)
            }
            FetcherKind::Directory { root } => read_dir_signature(root, kind, tag, cap),
        }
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
        match &self.inner {
            FetcherKind::Http { layout, .. } => {
                let url = layout
                    .asset(tag, name)
                    .map_err(|_| FetchError::Network("invalid URL".into()))?;
                Ok(self.get(url, cap, sink, progress)?.len)
            }
            FetcherKind::Directory { root } => stream_dir_asset(root, tag, name, cap, sink, progress),
        }
    }

    fn get(&self, url: Url, cap: u64, sink: &mut dyn Write, progress: &mut dyn FnMut(u64)) -> Result<Got, FetchError> {
        let FetcherKind::Http {
            layout,
            client,
            runtime,
        } = &self.inner
        else {
            return Err(FetchError::Network("HTTP get called on non-HTTP source".into()));
        };
        let timeout = BASE_TIMEOUT.saturating_add(Duration::from_secs(cap / MIN_RATE));
        runtime.block_on(async {
            let mut url = url;
            let mut first_redirect = None;
            for hop in 0..=MAX_REDIRECTS {
                let response = client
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
                    if !layout.redirect_allowed(&next) {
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

fn safe_basename(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

fn read_regular_capped(path: &Path, cap: u64) -> Result<Vec<u8>, FetchError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(FetchError::NotFound),
        Err(e) => return Err(FetchError::Network(format!("offline read failed: {e}"))),
    };
    if !meta.file_type().is_file() {
        return Err(FetchError::Network("offline source entry is not a regular file".into()));
    }
    if meta.len() > cap {
        return Err(FetchError::TooLarge);
    }
    let mut file = std::fs::File::open(path).map_err(|e| FetchError::Network(format!("offline open failed: {e}")))?;
    let mut out = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    let mut limited = std::io::Read::by_ref(&mut file).take(cap.saturating_add(1));
    limited
        .read_to_end(&mut out)
        .map_err(|e| FetchError::Network(format!("offline read failed: {e}")))?;
    if u64::try_from(out.len()).unwrap_or(u64::MAX) > cap {
        return Err(FetchError::TooLarge);
    }
    Ok(out)
}

fn read_dir_manifest(root: &Path, kind: SetKind, cap: u64) -> Result<FetchedManifest, FetchError> {
    let v1_manifest = root.join("v1").join(format!("{kind}.manifest.json"));
    let flat_manifest = root.join(format!("{kind}.manifest.json"));
    let (bytes, manifest_path) = match read_regular_capped(&v1_manifest, cap) {
        Ok(b) => (b, v1_manifest),
        Err(FetchError::NotFound) => (read_regular_capped(&flat_manifest, cap)?, flat_manifest),
        Err(e) => return Err(e),
    };
    // Resolve publication tag from sibling `.tag` file or from the manifest's `full.tag`.
    let tag_file = manifest_path.with_extension("tag");
    let tag = if let Ok(raw) = read_regular_capped(&tag_file, 128) {
        let s = String::from_utf8(raw)
            .map_err(|_| FetchError::Network("offline tag file is not UTF-8".into()))?
            .trim()
            .to_string();
        if !is_tag(&s) {
            return Err(FetchError::Network("offline tag is invalid".into()));
        }
        s
    } else {
        let parsed = crate::manifest::Manifest::parse(&bytes, kind)
            .map_err(|_| FetchError::Network("offline manifest has no valid publication tag".into()))?;
        parsed.full.tag
    };
    Ok(FetchedManifest { tag, bytes })
}

fn read_dir_signature(root: &Path, kind: SetKind, tag: &str, cap: u64) -> Result<Vec<u8>, FetchError> {
    if !is_tag(tag) {
        return Err(FetchError::Network("invalid offline tag".into()));
    }
    let tagged = root
        .join("v1")
        .join("tags")
        .join(tag)
        .join(format!("{kind}.manifest.json.sig"));
    match read_regular_capped(&tagged, cap) {
        Ok(b) => Ok(b),
        Err(FetchError::NotFound) => read_regular_capped(&root.join(format!("{kind}.manifest.json.sig")), cap),
        Err(e) => Err(e),
    }
}

fn stream_dir_asset(
    root: &Path,
    tag: &str,
    name: &str,
    cap: u64,
    sink: &mut dyn Write,
    progress: &mut dyn FnMut(u64),
) -> Result<u64, FetchError> {
    if !is_tag(tag) || !safe_basename(name) {
        return Err(FetchError::Network("invalid offline asset path".into()));
    }
    let tagged = root.join("v1").join("assets").join(tag).join(name);
    let path = if std::fs::symlink_metadata(&tagged).is_ok() {
        tagged
    } else {
        let flat = root.join(name);
        if std::fs::symlink_metadata(&flat).is_err() {
            return Err(FetchError::NotFound);
        }
        flat
    };
    let meta =
        std::fs::symlink_metadata(&path).map_err(|e| FetchError::Network(format!("offline stat failed: {e}")))?;
    if !meta.file_type().is_file() {
        return Err(FetchError::Network("offline asset is not a regular file".into()));
    }
    if meta.len() > cap {
        return Err(FetchError::TooLarge);
    }
    let mut file = std::fs::File::open(&path).map_err(|e| FetchError::Network(format!("offline open failed: {e}")))?;
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| FetchError::Network(format!("offline read failed: {e}")))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        if total > cap {
            return Err(FetchError::TooLarge);
        }
        let slice = buf.get(..n).unwrap_or(&[]);
        sink.write_all(slice)
            .map_err(|_| FetchError::Network("local write failed".into()))?;
        progress(total);
    }
    Ok(total)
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
