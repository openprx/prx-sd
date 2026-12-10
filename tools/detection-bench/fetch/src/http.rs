//! The HTTP seam of the fetcher: a small trait, the `reqwest` implementation, and body size caps.
//!
//! The Auth-Key header is marked sensitive (15.3) and sent only by a client that follows no redirects, so the
//! custom header can never be forwarded to another host. Transport errors are reduced to `without_url()` text.

use std::future::Future;
use std::time::Duration;

use reqwest::header::{CONTENT_TYPE, HeaderValue, RANGE};

use crate::keyfmt::AuthKey;

/// A response with its body read in full, up to the caller's cap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// True when the body is JSON: by content type, or by its first non-blank byte.
    pub fn looks_like_json(&self) -> bool {
        self.content_type.as_deref().is_some_and(|c| c.contains("json"))
            || self
                .body
                .iter()
                .find(|b| !b.is_ascii_whitespace())
                .is_some_and(|&b| b == b'{' || b == b'[')
    }
}

/// The class of a transport failure. It is what the failure counts print; the error text never is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TransportKind {
    /// The connect, read or whole-request timeout ran out.
    Timeout,
    /// The host name did not resolve.
    Dns,
    /// The TLS handshake or record layer failed (certificate, protocol, alert).
    Tls,
    /// Any other connect failure: refused, reset, unreachable.
    Connect,
    /// The response body broke off or could not be read.
    Body,
    /// A redirect was refused or looped.
    Redirect,
    /// Anything else, a request the client could not build included.
    Other,
}

impl TransportKind {
    pub const fn word(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Dns => "dns",
            Self::Tls => "tls",
            Self::Connect => "connect",
            Self::Body => "body",
            Self::Redirect => "redirect",
            Self::Other => "other",
        }
    }

    /// Classifies a `reqwest` error from its kind and the types and fixed prefixes of its source chain.
    fn of(e: &reqwest::Error) -> Self {
        if e.is_timeout() {
            return Self::Timeout;
        }
        if e.is_redirect() {
            return Self::Redirect;
        }
        if e.is_body() || e.is_decode() {
            return Self::Body;
        }
        // hyper-util wraps its own connector failures as `dns error` and `tcp connect error`; tokio-rustls wraps a
        // TLS failure as an `io::Error` carrying the rustls error, where a plain socket error carries none.
        let mut source = std::error::Error::source(e);
        while let Some(s) = source {
            let text = s.to_string();
            if text.starts_with("dns error") {
                return Self::Dns;
            }
            if text.starts_with("tcp connect error") {
                return Self::Connect;
            }
            if s.downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.get_ref().is_some())
            {
                return Self::Tls;
            }
            source = s.source();
        }
        if e.is_connect() { Self::Connect } else { Self::Other }
    }
}

/// A request failure. The text never contains the URL.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HttpError {
    #[error("transport: {1}")]
    Transport(TransportKind, String),
    #[error("body above {0} bytes")]
    TooLarge(u64),
}

/// The requests the fetcher makes.
pub trait Http {
    /// POST a form; `auth` adds the sensitive `Auth-Key` header.
    fn post_form(
        &self,
        url: &str,
        form: &[(&str, &str)],
        auth: Option<&AuthKey>,
        cap: u64,
    ) -> impl Future<Output = Result<HttpResponse, HttpError>>;

    /// GET, optionally one byte range `[offset, offset + len)`.
    fn get(
        &self,
        url: &str,
        range: Option<(u64, u64)>,
        cap: u64,
    ) -> impl Future<Output = Result<HttpResponse, HttpError>>;

    /// POST a JSON body.
    fn post_json(
        &self,
        url: &str,
        body: &serde_json::Value,
        cap: u64,
    ) -> impl Future<Output = Result<HttpResponse, HttpError>>;
}

/// The production client.
pub struct ReqwestHttp {
    /// Used for authenticated requests: no redirects.
    auth_client: reqwest::Client,
    /// Used for everything else: at most five redirects.
    client: reqwest::Client,
}

fn transport(e: reqwest::Error) -> HttpError {
    HttpError::Transport(TransportKind::of(&e), e.without_url().to_string())
}

impl ReqwestHttp {
    /// Builds both clients. `https_only` is false only in tests against a local server.
    pub fn new(https_only: bool) -> Result<Self, HttpError> {
        let build = |policy| {
            reqwest::Client::builder()
                .user_agent(concat!("prx-bench-fetch/", env!("CARGO_PKG_VERSION")))
                .https_only(https_only)
                .redirect(policy)
                .connect_timeout(Duration::from_secs(30))
                .timeout(Duration::from_secs(600))
                .build()
                .map_err(transport)
        };
        Ok(Self {
            auth_client: build(reqwest::redirect::Policy::none())?,
            client: build(reqwest::redirect::Policy::limited(5))?,
        })
    }

    async fn read(resp: reqwest::Response, cap: u64) -> Result<HttpResponse, HttpError> {
        let status = resp.status().as_u16();
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        if resp.content_length().is_some_and(|l| l > cap) {
            return Err(HttpError::TooLarge(cap));
        }
        let mut resp = resp;
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(transport)? {
            if body.len() as u64 + chunk.len() as u64 > cap {
                return Err(HttpError::TooLarge(cap));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(HttpResponse {
            status,
            content_type,
            body,
        })
    }
}

impl Http for ReqwestHttp {
    async fn post_form(
        &self,
        url: &str,
        form: &[(&str, &str)],
        auth: Option<&AuthKey>,
        cap: u64,
    ) -> Result<HttpResponse, HttpError> {
        let mut req = match auth {
            Some(key) => {
                let mut value = HeaderValue::from_bytes(key.bytes())
                    .map_err(|_| HttpError::Transport(TransportKind::Other, "key header".to_owned()))?;
                value.set_sensitive(true);
                self.auth_client.post(url).header("Auth-Key", value)
            }
            None => self.client.post(url),
        };
        req = req.form(form);
        let resp = req.send().await.map_err(transport)?;
        Self::read(resp, cap).await
    }

    async fn get(&self, url: &str, range: Option<(u64, u64)>, cap: u64) -> Result<HttpResponse, HttpError> {
        let mut req = self.client.get(url);
        if let Some((off, len)) = range {
            let last = off.saturating_add(len).saturating_sub(1);
            req = req.header(RANGE, format!("bytes={off}-{last}"));
        }
        let resp = req.send().await.map_err(transport)?;
        Self::read(resp, cap).await
    }

    async fn post_json(&self, url: &str, body: &serde_json::Value, cap: u64) -> Result<HttpResponse, HttpError> {
        let resp = self.client.post(url).json(body).send().await.map_err(transport)?;
        Self::read(resp, cap).await
    }
}

/// The tracing filter of 15.3: `hyper`, `reqwest`, `rustls` and `h2` are capped at `warn`.
pub fn log_filter(default: &str) -> tracing_subscriber::EnvFilter {
    tracing_subscriber::EnvFilter::new(format!(
        "{default},hyper=warn,hyper_util=warn,reqwest=warn,rustls=warn,h2=warn"
    ))
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;

    use super::*;

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    #[test]
    fn transport_errors_are_classified_without_their_text() {
        let closed = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        // A server that answers a TLS client hello with plain HTTP.
        let plain = TcpListener::bind("127.0.0.1:0").unwrap();
        let plain_addr = plain.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            if let Ok((mut s, _)) = plain.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok");
            }
        });
        rt().block_on(async {
            let http = ReqwestHttp::new(false).unwrap();
            let e = http.get(&format!("http://{closed}/"), None, 1024).await.unwrap_err();
            assert!(matches!(e, HttpError::Transport(TransportKind::Connect, _)), "{e:?}");
            let e = http
                .get(&format!("https://{plain_addr}/"), None, 1024)
                .await
                .unwrap_err();
            assert!(matches!(e, HttpError::Transport(TransportKind::Tls, _)), "{e:?}");
        });
        server.join().unwrap();
        assert_eq!(TransportKind::Dns.word(), "dns");
    }
}
