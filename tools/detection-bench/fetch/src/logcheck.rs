//! `fetch_never_logs_auth_key` (design 15.3): the real `reqwest` client against a local server, with the key in
//! the `Auth-Key` header, in a path segment and in a query string, a forced connection error, and a forced
//! 4xx response that echoes the whole request back. The captured log must not contain the key in any form.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, OnceLock};
use std::thread;

use parking_lot::Mutex;

use crate::http::{Http, ReqwestHttp};
use crate::keyfmt::tests::key_from;
use crate::logging::{SharedWriter, subscriber};
use crate::mb::{FileOutcome, get_file};
use crate::redact::Redactor;

const KEY: &str = "Zq7Kx9Lm2Np4Rs6Tv8Wy0Ab3Cd5Ef7Gh";

/// Serves `n` connections, answering each with 403 and the raw request as the body.
fn echo_server(n: usize) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let handle = thread::spawn(move || {
        for _ in 0..n {
            let (mut s, _) = listener.accept().unwrap();
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let got = s.read(&mut buf).unwrap();
                req.extend_from_slice(buf.get(..got).unwrap());
                let text = String::from_utf8_lossy(&req).to_string();
                if let Some(h) = text.find("\r\n\r\n") {
                    let len = text
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().to_owned())
                        })
                        .and_then(|v| v.parse::<usize>().ok())
                        .unwrap_or(0);
                    if req.len() >= h + 4 + len {
                        break;
                    }
                }
                if got == 0 {
                    break;
                }
            }
            let head = format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                req.len()
            );
            s.write_all(head.as_bytes()).unwrap();
            s.write_all(&req).unwrap();
        }
    });
    (addr, handle)
}

/// The process-wide log sink. A global subscriber is used instead of a scoped one, because the callsite
/// interest cache of `tracing` is shared with the other tests of this binary, which run in parallel.
fn sink() -> Arc<Mutex<Vec<u8>>> {
    static SINK: OnceLock<Arc<Mutex<Vec<u8>>>> = OnceLock::new();
    Arc::clone(SINK.get_or_init(|| {
        let sink = Arc::new(Mutex::new(Vec::new()));
        let _ = tracing::subscriber::set_global_default(subscriber(SharedWriter(Arc::clone(&sink))));
        sink
    }))
}

#[test]
fn fetch_never_logs_auth_key() {
    let sink = sink();
    let key = key_from(KEY);
    let redactor = Redactor::new(Some(key.bytes()));
    let (addr, server) = echo_server(2);
    let closed = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .to_string();
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let http = ReqwestHttp::new(false).unwrap();
            // Key in the header, in a path segment and in the query; the server echoes the request in a 403.
            let api = format!("http://{addr}/api/{KEY}/v1/?auth={KEY}");
            let out = get_file(&http, &api, &key, &"a".repeat(64), 1 << 20, &redactor).await;
            assert_eq!(out, FileOutcome::Fatal(403));
            // The same through a GET whose error text is logged by the caller.
            let r = http.get(&format!("http://{addr}/{KEY}?k={KEY}"), None, 1 << 20).await.unwrap();
            assert!(String::from_utf8_lossy(&r.body).contains(KEY), "the echo must carry the key for the test to mean anything");
            tracing::warn!(body = %redactor.body_excerpt(&r.body), url = %redactor.url(&format!("http://{addr}/{KEY}?k={KEY}")), "echo");
            // A forced connection error with the key in the URL.
            let bad = format!("http://{closed}/api/{KEY}/?auth={KEY}");
            assert_eq!(
                get_file(&http, &bad, &key, &"b".repeat(64), 1 << 20, &redactor).await,
                FileOutcome::Retry("transport_connect".to_owned())
            );
            let e = http.get(&bad, None, 1024).await.unwrap_err();
            assert!(!e.to_string().contains(KEY), "transport errors are reduced to without_url()");
        });
    }
    server.join().unwrap();
    let log = String::from_utf8(sink.lock().clone()).unwrap();
    assert!(
        log.contains(&format!("url=http://{addr}/api/[redacted]/v1/ status=403")),
        "the refusal was logged"
    );
    assert!(
        log.contains(&format!("url=http://{closed}/api/[redacted]/")),
        "the connection error was logged"
    );
    let lower = KEY.to_ascii_lowercase();
    for form in [KEY, lower.as_str(), &KEY[..16], &KEY[16..]] {
        assert!(!log.contains(form), "key material in the log");
    }
}
