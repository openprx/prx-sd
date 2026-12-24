//! Shared fixtures of the update client tests: test keys, releases built
//! by the test, a local HTTP server in the mirror layout (4.2), a settable
//! clock, and the active-set snapshot of `assert_active_set_unchanged`.
//!
//! Everything is inert: synthetic YARA rules, hash lines and JSON files.
#![allow(
    clippy::match_wildcard_for_single_variants,
    clippy::assert_is_empty,
    clippy::case_sensitive_file_extension_comparisons,
    clippy::format_collect,
    clippy::type_complexity,
    clippy::unused_self,
    clippy::redundant_closure_for_method_calls,
    clippy::map_unwrap_or,
    clippy::manual_ok_err,
    clippy::cast_possible_wrap,
    clippy::too_many_lines,
    clippy::doc_markdown,
    clippy::unreadable_literal,
    clippy::needless_pass_by_value,
    clippy::similar_names,
    clippy::items_after_statements,
    clippy::significant_drop_tightening,
    clippy::option_if_let_else,
    clippy::semicolon_if_nothing_returned,
    dead_code,
    clippy::disallowed_methods, // test pin tables (P007-update-format 3.1 item 4)
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::missing_panics_doc,
    clippy::must_use_candidate,
    clippy::return_self_not_must_use,
    clippy::cast_possible_truncation,
    clippy::new_without_default,
    clippy::missing_const_for_fn
)]

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use chrono::{DateTime, Duration as Days, TimeZone, Utc};
use parking_lot::Mutex;
use prx_sd_crypto::{Crypto, HashLabel, Label, Role, SigningKey};
use prx_sd_updater::{
    ClientInfo, Clock, DataDir, Keyring, KindValidator, PinEpoch, Semver, SetKind, UpdateError, UpdateOptions,
    UpdateReport, UpdateSource, Validators,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};

/// A test CA and a loopback server certificate issued by it, generated
/// once per test process (nothing of it is stored in the repository).
pub struct TlsFixture {
    /// The CA certificate, PEM: the extra root of the `test-hooks` build.
    pub ca_pem: Vec<u8>,
    server_der: Vec<u8>,
    server_pkcs8: Vec<u8>,
}

pub static TLS: LazyLock<TlsFixture> = LazyLock::new(|| {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose,
        SanType,
    };
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "prx-sd updater test CA");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let server_key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.distinguished_name.push(DnType::CommonName, "127.0.0.1");
    params
        .subject_alt_names
        .push(SanType::IpAddress(std::net::IpAddr::from([127, 0, 0, 1])));
    params.is_ca = IsCa::ExplicitNoCa;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server = params.signed_by(&server_key, &issuer).unwrap();
    TlsFixture {
        ca_pem: ca_cert.pem().into_bytes(),
        server_der: server.der().to_vec(),
        server_pkcs8: server_key.serialize_der(),
    }
});

pub fn crypto() -> &'static Crypto {
    prx_sd_crypto::crypto().unwrap()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    let mut h = prx_sd_crypto::Hasher::new();
    h.update(bytes);
    h.finish().unwrap()
}

fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Test keys: `signatures` epochs 1 to 3, `trust` epochs 1 and 2,
/// `releases` epoch 1, plus a key that is not pinned.
pub struct TestKeys {
    pub sig: Vec<SigningKey>,
    pub trust: Vec<SigningKey>,
    pub releases: SigningKey,
    pub unpinned: SigningKey,
    pub keyring: Keyring,
    pub table: &'static [PinEpoch],
}

impl TestKeys {
    pub fn new() -> Self {
        let c = crypto();
        let gen_key = || c.generate_signing_key().unwrap();
        let sig: Vec<SigningKey> = (0..3).map(|_| gen_key()).collect();
        let trust: Vec<SigningKey> = (0..2).map(|_| gen_key()).collect();
        let releases = gen_key();
        let unpinned = gen_key();
        let mut table = Vec::new();
        for (i, k) in sig.iter().enumerate() {
            table.push(PinEpoch {
                key: *k.public_key().as_bytes(),
                role: Role::Signatures,
                epoch: i as u32 + 1,
            });
        }
        for (i, k) in trust.iter().enumerate() {
            table.push(PinEpoch {
                key: *k.public_key().as_bytes(),
                role: Role::Trust,
                epoch: i as u32 + 1,
            });
        }
        table.push(PinEpoch {
            key: *releases.public_key().as_bytes(),
            role: Role::Releases,
            epoch: 1,
        });
        let table: &'static [PinEpoch] = Box::leak(table.into_boxed_slice());
        let keyring = Keyring::from_table(c, table).unwrap();
        Self {
            sig,
            trust,
            releases,
            unpinned,
            keyring,
            table,
        }
    }

    /// The current signing key of a kind (epoch 1).
    pub fn for_kind(&self, kind: SetKind) -> &SigningKey {
        match kind {
            SetKind::TrustData => &self.trust[0],
            _ => &self.sig[0],
        }
    }
}

/// A signature file `prx-sd-sig/1` over `content`.
pub fn sign_file(key: &SigningKey, label: Label, content: &[u8]) -> Vec<u8> {
    let c = crypto();
    let sig = c.sign_labeled(key, label, content).unwrap();
    let key_id = c.key_id(&key.public_key()).unwrap();
    serde_json::to_vec(&json!({
        "format": "prx-sd-sig/1",
        "suite": 1,
        "label": label.as_str(),
        "key_id": hex(key_id.as_bytes()),
        "signature": base64(sig.as_bytes()),
    }))
    .unwrap()
}

pub fn zstd(bytes: &[u8]) -> Vec<u8> {
    zstd::encode_all(bytes, 3).unwrap()
}

pub fn time(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

pub fn fmt_time(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

pub fn serial_of(t: DateTime<Utc>) -> u64 {
    t.format("%Y%m%d%H%M%S").to_string().parse().unwrap()
}

/// One tar entry of a fixture bundle.
#[derive(Clone)]
pub enum TarEntry {
    /// A regular file at a raw path (written into the header as is).
    File(Vec<u8>, Vec<u8>),
    /// A raw entry: path, type flag, data, link name.
    Raw(Vec<u8>, u8, Vec<u8>, Vec<u8>),
    /// A regular file whose path is given by a pax `path` record.
    PaxPath(String, Vec<u8>),
    /// A pax global header (`g`) with one record.
    PaxGlobal,
}

pub fn ustar_header(path: &[u8], kind: u8, size: u64, link: &[u8]) -> tar::Header {
    let mut h = tar::Header::new_ustar();
    {
        let old = h.as_old_mut();
        old.name = [0; 100];
        old.name[..path.len().min(100)].copy_from_slice(&path[..path.len().min(100)]);
        old.linkname = [0; 100];
        old.linkname[..link.len().min(100)].copy_from_slice(&link[..link.len().min(100)]);
    }
    h.set_size(size);
    h.set_mode(0o644);
    h.set_mtime(0);
    h.set_uid(0);
    h.set_gid(0);
    h.set_entry_type(tar::EntryType::new(kind));
    h.set_cksum();
    h
}

fn pax_record(key: &str, value: &str) -> Vec<u8> {
    let body = format!(" {key}={value}\n");
    let mut len = body.len() + 1;
    loop {
        let rec = format!("{len}{body}");
        if rec.len() == len {
            return rec.into_bytes();
        }
        len = rec.len();
    }
}

pub fn tar_bundle(entries: &[TarEntry]) -> Vec<u8> {
    let mut b = tar::Builder::new(Vec::new());
    for e in entries {
        match e {
            TarEntry::File(path, data) => {
                b.append(&ustar_header(path, b'0', data.len() as u64, b""), data.as_slice())
                    .unwrap();
            }
            TarEntry::Raw(path, kind, data, link) => {
                b.append(&ustar_header(path, *kind, data.len() as u64, link), data.as_slice())
                    .unwrap();
            }
            TarEntry::PaxPath(path, data) => {
                let rec = pax_record("path", path);
                b.append(&ustar_header(b"PaxHeader", b'x', rec.len() as u64, b""), rec.as_slice())
                    .unwrap();
                b.append(
                    &ustar_header(b"placeholder", b'0', data.len() as u64, b""),
                    data.as_slice(),
                )
                .unwrap();
            }
            TarEntry::PaxGlobal => {
                let rec = pax_record("comment", "global");
                b.append(
                    &ustar_header(b"GlobalHead", b'g', rec.len() as u64, b""),
                    rec.as_slice(),
                )
                .unwrap();
            }
        }
    }
    b.into_inner().unwrap()
}

/// A release under construction.
#[derive(Clone)]
pub struct Release {
    pub kind: SetKind,
    pub created: DateTime<Utc>,
    pub expires: DateTime<Utc>,
    pub tag: String,
    pub min_client: String,
    pub files: BTreeMap<String, Vec<u8>>,
    /// Overrides the tar entries (default: the files, sorted).
    pub entries: Option<Vec<TarEntry>>,
    /// Overrides the index JSON (default: built from the files).
    pub index_json: Option<Vec<u8>>,
    /// Changes the manifest JSON before signing.
    pub patch: Option<Arc<dyn Fn(&mut Value) + Send + Sync>>,
    /// Overrides the full bundle bytes (default: zstd of the tar).
    pub bundle: Option<Vec<u8>>,
}

/// The published bytes of a release.
#[derive(Clone)]
pub struct Built {
    pub kind: SetKind,
    pub serial: u64,
    pub tag: String,
    pub manifest: Vec<u8>,
    pub sig: Vec<u8>,
    pub index_zst: Vec<u8>,
    pub index_name: String,
    pub bundle: Vec<u8>,
    pub full_name: String,
    pub digest: [u8; 32],
}

pub const YARA_RULE: &str = "rule prx_test_marker { strings: $a = \"PRX-SD-TEST-MARKER\" condition: $a }\n";

pub fn default_files(kind: SetKind, salt: &str) -> BTreeMap<String, Vec<u8>> {
    let mut f = BTreeMap::new();
    match kind {
        SetKind::Signatures => {
            f.insert("yara/test/marker.yar".into(), YARA_RULE.as_bytes().to_vec());
            f.insert(
                "hashes/sha256/test.txt".into(),
                format!("{} Test.Marker.{salt}\n", hex(&sha256(salt.as_bytes()))).into_bytes(),
            );
            f.insert("ioc/ip-blocklist.txt".into(), b"192.0.2.1\n".to_vec());
        }
        SetKind::TrustData => {
            f.insert(
                "allowlist/entries.json".into(),
                format!("{{\"salt\":\"{salt}\"}}").into_bytes(),
            );
            f.insert("object-sets/default.json".into(), b"{}".to_vec());
        }
        SetKind::Models => {
            f.insert(
                "model-rules/known-templates.json".into(),
                format!("[\"{salt}\"]").into_bytes(),
            );
        }
    }
    f
}

fn lifetime_days(kind: SetKind) -> i64 {
    match kind {
        SetKind::Signatures => 14,
        SetKind::TrustData => 30,
        SetKind::Models => 90,
    }
}

impl Release {
    pub fn new(kind: SetKind, created: DateTime<Utc>) -> Self {
        let salt = serial_of(created).to_string();
        Self {
            kind,
            created,
            expires: created + Days::days(lifetime_days(kind)),
            tag: format!("r{}", serial_of(created + Days::seconds(5))),
            min_client: "0.1.0".into(),
            files: default_files(kind, &salt),
            entries: None,
            index_json: None,
            patch: None,
            bundle: None,
        }
    }

    pub fn patch(mut self, f: impl Fn(&mut Value) + Send + Sync + 'static) -> Self {
        self.patch = Some(Arc::new(f));
        self
    }

    pub fn index_value(&self) -> Value {
        let files: Vec<Value> = self
            .files
            .iter()
            .map(|(p, d)| json!({"path": p, "size": d.len(), "sha256": hex(&sha256(d))}))
            .collect();
        json!({"schema": "prx-sd-index/1", "kind": self.kind.as_str(), "serial": serial_of(self.created), "files": files})
    }

    /// Builds and signs with `key`.
    pub fn build_with(&self, key: &SigningKey) -> Built {
        let serial = serial_of(self.created);
        let kind = self.kind;
        let index_json = self
            .index_json
            .clone()
            .unwrap_or_else(|| serde_json::to_vec(&self.index_value()).unwrap());
        let index_zst = zstd(&index_json);
        let entries = self.entries.clone().unwrap_or_else(|| {
            self.files
                .iter()
                .map(|(p, d)| TarEntry::File(p.as_bytes().to_vec(), d.clone()))
                .collect()
        });
        let bundle = self.bundle.clone().unwrap_or_else(|| zstd(&tar_bundle(&entries)));
        let digest = crypto().hash_labeled(HashLabel::Index, &index_json).unwrap();
        let unpacked: u64 = self.files.values().map(|d| d.len() as u64).sum();
        let index_name = format!("{kind}-{serial}.index.json.zst");
        let full_name = format!("{kind}-{serial}.full.tar.zst");
        let mut m = json!({
            "schema": "prx-sd-manifest/1",
            "product": "prx-sd",
            "kind": kind.as_str(),
            "serial": serial,
            "created": fmt_time(self.created),
            "expires": fmt_time(self.expires),
            "min_client": self.min_client,
            "source": {"repository": "sylvode/sd-signatures", "commit": "a".repeat(40)},
            "index": {"tag": self.tag, "name": index_name, "size": index_zst.len(),
                      "sha256": hex(&sha256(&index_zst)), "digest": hex(&digest),
                      "files": self.files.len(), "unpacked_size": unpacked},
            "full": {"tag": self.tag, "name": full_name, "size": bundle.len(), "sha256": hex(&sha256(&bundle))},
            "deltas": [],
            "counts": {"yara_files": 1}
        });
        if let Some(p) = &self.patch {
            p(&mut m);
        }
        let manifest = serde_json::to_vec(&m).unwrap();
        let sig = sign_file(key, kind.label(), &manifest);
        Built {
            kind,
            serial,
            tag: self.tag.clone(),
            manifest,
            sig,
            index_zst,
            index_name,
            bundle,
            full_name,
            digest,
        }
    }
}

impl Built {
    /// The same manifest bytes signed again by `key`.
    pub fn resigned(&self, key: &SigningKey) -> Self {
        let mut out = self.clone();
        out.sig = sign_file(key, self.kind.label(), &self.manifest);
        out
    }

    /// Other manifest bytes, signed by `key`.
    pub fn remanifest(&self, manifest: Vec<u8>, key: &SigningKey) -> Self {
        let mut out = self.clone();
        out.sig = sign_file(key, self.kind.label(), &manifest);
        out.manifest = manifest;
        out
    }

    /// The same signature file with other JSON whitespace.
    pub fn sig_reformatted(&self) -> Self {
        let mut out = self.clone();
        let v: Value = serde_json::from_slice(&self.sig).unwrap();
        out.sig = serde_json::to_vec_pretty(&v).unwrap();
        out
    }
}

/// A recorded request.
#[derive(Debug, Clone)]
pub struct Request {
    pub path: String,
    pub headers: Vec<(String, String)>,
}

#[derive(Clone)]
pub enum Route {
    Body(u16, Vec<u8>),
    Redirect(String),
}

/// A local HTTP/1.1 server in the mirror layout.
pub struct Server {
    pub port: u16,
    scheme: &'static str,
    routes: Arc<Mutex<HashMap<String, Route>>>,
    pub requests: Arc<Mutex<Vec<Request>>>,
}

impl Server {
    pub fn start() -> Self {
        Self::start_with(None)
    }

    /// An HTTPS server on 127.0.0.1 with the generated server certificate
    /// of [`TLS`] (issued by its test CA, which only the `test-hooks` build
    /// can add as a root).
    pub fn start_tls() -> Self {
        // Test-only loopback TLS server reusing the existing `ring` crypto crate.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let certs = vec![CertificateDer::from(TLS.server_der.clone())];
        let private = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(TLS.server_pkcs8.clone()));
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, private)
            .unwrap();
        Self::start_with(Some(Arc::new(config)))
    }

    fn start_with(tls: Option<Arc<rustls::ServerConfig>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let routes: Arc<Mutex<HashMap<String, Route>>> = Arc::default();
        let requests: Arc<Mutex<Vec<Request>>> = Arc::default();
        let (r, q) = (routes.clone(), requests.clone());
        let scheme = if tls.is_some() { "https" } else { "http" };
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let (r, q, tls) = (r.clone(), q.clone(), tls.clone());
                std::thread::spawn(move || match tls {
                    None => serve(stream, &r, &q),
                    Some(config) => {
                        let Ok(conn) = rustls::ServerConnection::new(config) else {
                            return;
                        };
                        let mut tls_stream = rustls::StreamOwned::new(conn, stream);
                        serve(&mut tls_stream, &r, &q);
                        tls_stream.conn.send_close_notify();
                        let _ = tls_stream.flush();
                    }
                });
            }
        });
        Self {
            port,
            scheme,
            routes,
            requests,
        }
    }

    pub fn base(&self) -> String {
        format!("{}://127.0.0.1:{}", self.scheme, self.port)
    }

    pub fn set(&self, path: &str, route: Route) {
        self.routes.lock().insert(path.to_string(), route);
    }

    pub fn remove(&self, path: &str) {
        self.routes.lock().remove(path);
    }

    /// Publishes a release: the untagged manifest redirects to its tag.
    pub fn publish(&self, b: &Built) {
        self.publish_as(b, b.kind);
    }

    /// Publishes a release under the manifest paths of `kind`.
    pub fn publish_as(&self, b: &Built, kind: SetKind) {
        let tagged = format!("/v1/tags/{}/{kind}.manifest.json", b.tag);
        self.set(&format!("/v1/{kind}.manifest.json"), Route::Redirect(tagged.clone()));
        self.set(&tagged, Route::Body(200, b.manifest.clone()));
        self.set(&format!("{tagged}.sig"), Route::Body(200, b.sig.clone()));
        self.set(
            &format!("/v1/assets/{}/{}", b.tag, b.index_name),
            Route::Body(200, b.index_zst.clone()),
        );
        self.set(
            &format!("/v1/assets/{}/{}", b.tag, b.full_name),
            Route::Body(200, b.bundle.clone()),
        );
    }

    pub fn paths(&self) -> Vec<String> {
        self.requests.lock().iter().map(|r| r.path.clone()).collect()
    }
}

fn serve<S: Read + Write>(mut stream: S, routes: &Mutex<HashMap<String, Route>>, requests: &Mutex<Vec<Request>>) {
    // The request head, byte by byte up to the blank line (64 KiB cap).
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() > 64 * 1024 || !matches!(stream.read(&mut byte), Ok(1)) {
            return;
        }
        head.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut lines = text.split("\r\n");
    let path = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_string();
    let mut headers = Vec::new();
    for h in lines.filter(|l| !l.is_empty()) {
        if let Some((k, v)) = h.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    requests.lock().push(Request {
        path: path.clone(),
        headers,
    });
    let route = routes.lock().get(&path).cloned();
    let response = match route {
        Some(Route::Body(status, body)) => {
            let mut r = format!(
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .into_bytes();
            r.extend_from_slice(&body);
            r
        }
        Some(Route::Redirect(to)) => {
            format!("HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .into_bytes()
        }
        None => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
    };
    let _ = stream.write_all(&response);
    let _ = stream.flush();
}

/// A settable clock.
pub struct TestClock(pub Mutex<DateTime<Utc>>);

impl TestClock {
    pub fn set(&self, t: DateTime<Utc>) {
        *self.0.lock() = t;
    }
    pub fn get(&self) -> DateTime<Utc> {
        *self.0.lock()
    }
    pub fn advance(&self, d: Days) {
        let t = self.get() + d;
        self.set(t);
    }
}

impl Clock for TestClock {
    fn now(&self) -> DateTime<Utc> {
        *self.0.lock()
    }
}

/// A consumer validator that accepts or refuses every tree.
pub struct FixedValidator(pub bool);

impl KindValidator for FixedValidator {
    fn validate(&self, kind: SetKind, tree: &Path) -> Result<(), Vec<String>> {
        assert!(tree.is_dir(), "{kind}: validator gets the staging tree");
        if self.0 {
            Ok(())
        } else {
            Err(vec!["consumer validator refused the tree".into()])
        }
    }
}

pub static ACCEPT: FixedValidator = FixedValidator(true);
pub static REFUSE: FixedValidator = FixedValidator(false);

/// One test's world.
pub struct Env {
    pub tmp: tempfile::TempDir,
    pub data: PathBuf,
    pub keys: TestKeys,
    pub server: Server,
    pub clock: TestClock,
}

pub const START: &str = "2026-12-08T12:00:00Z";

impl Env {
    pub fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let data = tmp.path().join("data");
        std::fs::create_dir(&data).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self {
            tmp,
            data,
            keys: TestKeys::new(),
            server: Server::start(),
            clock: TestClock(Mutex::new(time(START))),
        }
    }

    pub fn data_dir(&self) -> DataDir {
        DataDir::open(&self.data).unwrap()
    }

    pub fn source(&self) -> UpdateSource {
        UpdateSource::Mirror {
            base: self.server.base(),
            allow_plain_http: false,
        }
    }

    pub fn client(&self) -> ClientInfo {
        ClientInfo {
            version: Semver::parse("0.6.0").unwrap(),
        }
    }

    pub fn opts(&self) -> UpdateOptions<'_> {
        UpdateOptions {
            clock: &self.clock,
            validators: Validators {
                trust_data: Some(&ACCEPT),
                models: Some(&ACCEPT),
            },
            bad_signature_retry: Duration::ZERO,
            ..UpdateOptions::default()
        }
    }

    pub fn update_with(&self, kinds: &[SetKind], opts: &UpdateOptions<'_>) -> Result<UpdateReport, UpdateError> {
        prx_sd_updater::update(
            &self.data_dir(),
            &self.keys.keyring,
            &self.source(),
            &self.client(),
            kinds,
            opts,
            &|_| {},
        )
    }

    pub fn update(&self, kind: SetKind) -> prx_sd_updater::KindResult {
        let report = self.update_with(&[kind], &self.opts()).unwrap();
        report.outcome(kind).unwrap().clone()
    }

    /// A release created `ago` before the clock.
    pub fn release(&self, kind: SetKind, ago: Days) -> Release {
        Release::new(kind, self.clock.get() - ago)
    }

    /// Builds with the kind's epoch-1 key and publishes.
    pub fn publish(&self, r: &Release) -> Built {
        let b = r.build_with(self.keys.for_kind(r.kind));
        self.server.publish(&b);
        b
    }

    pub fn kind_dir(&self, kind: SetKind) -> PathBuf {
        self.data.join("sets").join(kind.as_str())
    }

    pub fn pointer(&self, kind: SetKind) -> Option<String> {
        std::fs::read_to_string(self.kind_dir(kind).join("current"))
            .ok()
            .map(|s| s.trim_end().to_string())
    }

    pub fn state(&self) -> Value {
        serde_json::from_slice(&std::fs::read(self.data.join("sets/state.json")).unwrap()).unwrap()
    }

    pub fn kind_state(&self, kind: SetKind) -> Value {
        self.state()["kinds"][kind.as_str()].clone()
    }

    pub fn snapshot(&self, kind: SetKind) -> Snapshot {
        let pointer = self.pointer(kind);
        let mut files = BTreeMap::new();
        if let Some(p) = &pointer {
            walk(&self.kind_dir(kind).join(p), "", &mut files);
        }
        Snapshot { pointer, files }
    }

    pub fn set_dirs(&self, kind: SetKind) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(self.kind_dir(kind))
            .map(|d| {
                d.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| n.len() == 14 && n.bytes().all(|b| b.is_ascii_digit()))
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    }
}

/// Listing and file hashes of the active set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub pointer: Option<String>,
    pub files: BTreeMap<String, [u8; 32]>,
}

fn walk(dir: &Path, prefix: &str, out: &mut BTreeMap<String, [u8; 32]>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let rel = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let ft = e.file_type().unwrap();
        if ft.is_dir() {
            walk(&e.path(), &rel, out);
        } else {
            let mut data = Vec::new();
            std::fs::File::open(e.path()).unwrap().read_to_end(&mut data).unwrap();
            out.insert(rel, sha256(&data));
        }
    }
}

/// The listing and file hashes of the active set are identical.
pub fn assert_active_set_unchanged(before: &Snapshot, after: &Snapshot) {
    assert_eq!(before, after, "the active set changed");
}

/// Asserts the outcome is a refusal with `expected`.
#[track_caller]
pub fn assert_refused(result: &prx_sd_updater::KindResult, expected: &UpdateError) {
    match result {
        prx_sd_updater::KindResult::Refused { error } => assert_eq!(error, expected),
        other => panic!("expected refusal {expected:?}, got {other:?}"),
    }
}

#[track_caller]
pub fn assert_refused_matches(result: &prx_sd_updater::KindResult, pred: impl Fn(&UpdateError) -> bool) {
    match result {
        prx_sd_updater::KindResult::Refused { error } => assert!(pred(error), "unexpected refusal {error:?}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

pub fn utc(y: i32, m: u32, d: u32, h: u32) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(y, m, d, h, 0, 0).unwrap()
}
