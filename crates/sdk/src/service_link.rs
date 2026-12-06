//! Status socket of the root protection service (contract A29).
//!
//! Against code running as the same user, nothing that user can write or
//! start proves that the protection service runs. The only anchor such code
//! cannot forge is another uid: a service running as root, which proves
//! itself through the peer credentials the kernel reports for a Unix socket
//! in a directory only root can write.
//!
//! [`ServiceBeacon`] is the server: `sd daemon` and `sd monitor` start it
//! when they run as root, after the file monitor watches. The client is the
//! SDK's own probe behind [`crate::Sdk::service_status`] and
//! [`crate::Sdk::dashboard`]; it fails closed at every step and gives up after
//! 500 ms.
//!
//! The protocol is one request line, `PRXSD-STATUS 1`, answered with one
//! JSON line of at most 1 KiB, then the connection is closed. Nothing in the
//! reply is secret: the socket is readable by every local user.
//!
//! Unix only. On other platforms the probe reports
//! [`SystemService::Unsupported`] and no beacon starts.

#[cfg(any(unix, feature = "test-hooks"))]
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

#[cfg(unix)]
use chrono::{DateTime, Utc};
pub use prx_sd_realtime::liveness::SourceLiveness;
#[cfg(unix)]
use serde::{Deserialize, Serialize};

use crate::status::SystemService;
#[cfg(unix)]
use crate::status::{ServiceProof, ServiceProofFailure};

/// File name of the socket inside the directory of a [`ServiceLink`].
const SOCKET_NAME: &str = "status.sock";
/// The only request the beacon answers.
#[cfg(unix)]
const REQUEST: &[u8] = b"PRXSD-STATUS 1\n";
/// Most bytes the beacon reads from a connection.
#[cfg(unix)]
const REQUEST_MAX: u64 = 32;
/// Most bytes of a reply, newline included.
#[cfg(unix)]
const REPLY_MAX: usize = 1024;
#[cfg(unix)]
const MAGIC: &str = "prx-sd-status";
#[cfg(unix)]
const PROTO: u32 = 1;
/// Total time the probe may take, from the first `lstat` to the parsed reply.
#[cfg(unix)]
const PROBE_DEADLINE: Duration = Duration::from_millis(500);
/// Time the beacon gives one connection.
#[cfg(unix)]
const CONNECTION_DEADLINE: Duration = Duration::from_secs(1);
/// Connections the beacon serves at once; further ones are closed at once.
#[cfg(unix)]
const MAX_CONNECTIONS: usize = 8;
/// Oldest heartbeat the probe accepts.
#[cfg(unix)]
const MAX_HEARTBEAT_AGE_SECS: u64 = 30;
/// Longest a [`Heartbeat::hold`] keeps the loop age at 0 (contract A29a).
const MAX_HOLD: Duration = Duration::from_secs(120);

/// Where the status socket is and whom it must belong to.
///
/// Outside the SDK's own tests this is always [`ServiceLink::system`]: the
/// fixed system location, owned by and served by uid 0. Other locations and
/// uids exist only with the `test-hooks` feature, which only the SDK's own
/// dev-dependency enables, so that tests can run server and probe without
/// root; the fields are private and nothing reads a link from a file or a
/// request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceLink {
    /// Directory that holds `status.sock`.
    dir: PathBuf,
    /// Owner the directory and the socket must have.
    #[cfg(unix)]
    owner_uid: u32,
    /// Uid the kernel must report for the process serving the socket.
    #[cfg(unix)]
    peer_uid: u32,
}

impl ServiceLink {
    /// The system location: `/run/prx-sd` on Linux, `/var/run/prx-sd` on
    /// macOS (through its physical path `/private/var/run/prx-sd`), owner
    /// and peer uid 0.
    pub fn system() -> Self {
        Self {
            dir: system_dir(),
            #[cfg(unix)]
            owner_uid: 0,
            #[cfg(unix)]
            peer_uid: 0,
        }
    }

    /// Another location, with the uids the directory, the socket and the
    /// serving process must have. Tests only (feature `test-hooks`).
    #[cfg(feature = "test-hooks")]
    pub fn at(dir: impl Into<PathBuf>, owner_uid: u32, peer_uid: u32) -> Self {
        #[cfg(not(unix))]
        let _ = (owner_uid, peer_uid);
        Self {
            dir: dir.into(),
            #[cfg(unix)]
            owner_uid,
            #[cfg(unix)]
            peer_uid,
        }
    }

    /// Path of the socket.
    pub fn socket_path(&self) -> PathBuf {
        self.dir.join(SOCKET_NAME)
    }
}

impl Default for ServiceLink {
    fn default() -> Self {
        Self::system()
    }
}

fn system_dir() -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from("/private/var/run/prx-sd")
    } else {
        PathBuf::from("/run/prx-sd")
    }
}

/// Liveness stamp of the service's event loop, bound to its monitoring
/// source (contracts A29 and A29a).
///
/// The loop stamps it on every iteration and on a 10 s tick. The beacon
/// reports the older of the loop age and the source age, so a wedged loop or
/// a wedged source behind a live beacon shows as a stale heartbeat, and a
/// dead source as one that never comes back. Ages are monotonic
/// ([`Instant`]), never wall time. Cheap to clone.
#[derive(Debug, Clone)]
pub struct Heartbeat(Arc<HeartbeatInner>);

#[derive(Debug)]
struct HeartbeatInner {
    /// Creation time; the loop stamp is milliseconds since then.
    base: Instant,
    /// Milliseconds since `base` of the last loop stamp; a hold moves it into
    /// the future.
    loop_ms: AtomicU64,
    /// The monitoring source, if bound.
    #[cfg_attr(not(unix), allow(dead_code))]
    source: Option<SourceLiveness>,
}

impl Heartbeat {
    /// A heartbeat stamped now, without a source.
    pub fn new() -> Self {
        Self::build(None)
    }

    /// A heartbeat stamped now that also reports the age of `source`
    /// (contract A29a): a source without idle stamping (notify) adds nothing
    /// while alive, and a dead source makes the reported age `u64::MAX`.
    pub fn with_source(source: SourceLiveness) -> Self {
        Self::build(Some(source))
    }

    fn build(source: Option<SourceLiveness>) -> Self {
        let heartbeat = Self(Arc::new(HeartbeatInner {
            base: Instant::now(),
            loop_ms: AtomicU64::new(0),
            source,
        }));
        heartbeat.stamp();
        heartbeat
    }

    /// Record that the event loop is alive. Ends a [`hold`](Self::hold).
    pub fn stamp(&self) {
        self.0.loop_ms.store(self.ms_at(Instant::now()), Ordering::Release);
    }

    /// Keep the loop age at 0 for `min(lease, 120 s)`, for long work inside
    /// the loop (a scan, a signature reload); the next [`stamp`](Self::stamp)
    /// ends it. A work item that hangs shows as stale at most 30 s after the
    /// hold ran out. A hold never covers the source.
    pub fn hold(&self, lease: Duration) {
        let lease = u64::try_from(lease.min(MAX_HOLD).as_millis()).unwrap_or(u64::MAX);
        let until = self.ms_at(Instant::now()).saturating_add(lease);
        self.0.loop_ms.store(until, Ordering::Release);
    }

    fn ms_at(&self, now: Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(self.0.base).as_millis()).unwrap_or(u64::MAX)
    }

    /// The hold-aware loop age in milliseconds, without the source (contract
    /// A29a addendum): 0 during a hold. Lock-free and allocation-free, for
    /// the service's watchdog thread.
    pub fn loop_age_ms(&self) -> u64 {
        self.loop_age_ms_at(Instant::now())
    }

    fn loop_age_ms_at(&self, now: Instant) -> u64 {
        self.ms_at(now).saturating_sub(self.0.loop_ms.load(Ordering::Acquire))
    }

    /// Age the beacon reports at `now`, in milliseconds: the older of the
    /// loop age and the source age; `u64::MAX` once the source is dead.
    #[cfg_attr(not(unix), allow(dead_code))]
    fn reported_age_ms_at(&self, now: Instant) -> u64 {
        let loop_age = self.loop_age_ms_at(now);
        let source_age = match &self.0.source {
            None => 0,
            Some(source) if source.is_dead() => return u64::MAX,
            Some(source) => source.age_ms_at(now).unwrap_or(0),
        };
        loop_age.max(source_age)
    }

    /// [`reported_age_ms_at`](Self::reported_age_ms_at) in whole seconds;
    /// `u64::MAX` stays `u64::MAX`.
    #[cfg_attr(not(unix), allow(dead_code))]
    fn reported_age_secs_at(&self, now: Instant) -> u64 {
        match self.reported_age_ms_at(now) {
            u64::MAX => u64::MAX,
            ms => ms / 1000,
        }
    }
}

impl Default for Heartbeat {
    fn default() -> Self {
        Self::new()
    }
}

/// Monitoring back end the service runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum BeaconBackend {
    Fanotify,
    Notify,
    Ebpf,
}

impl BeaconBackend {
    /// Name on the wire.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fanotify => "fanotify",
            Self::Notify => "notify",
            Self::Ebpf => "ebpf",
        }
    }
}

/// What the beacon reports about the service besides its pid, start time and
/// heartbeat.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BeaconInfo {
    /// Data directory of the service; canonicalised when the beacon starts.
    pub data_dir: PathBuf,
    /// Number of watched paths.
    pub watching: u32,
    pub backend: BeaconBackend,
}

impl BeaconInfo {
    pub fn new(data_dir: impl Into<PathBuf>, watching: u32, backend: BeaconBackend) -> Self {
        Self {
            data_dir: data_dir.into(),
            watching,
            backend,
        }
    }
}

/// The reply line, on both sides.
#[cfg(unix)]
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Reply {
    magic: String,
    proto: u32,
    pid: u32,
    started_at: DateTime<Utc>,
    heartbeat_age_secs: u64,
    version: String,
    data_dir: String,
    watching: u32,
    backend: String,
}

#[cfg(unix)]
impl Reply {
    /// The line on the wire, newline included; refused above 1 KiB.
    fn encode(&self) -> io::Result<Vec<u8>> {
        let mut line = serde_json::to_vec(self).map_err(io::Error::other)?;
        line.push(b'\n');
        if line.len() > REPLY_MAX {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "status reply would exceed 1 KiB (data directory path too long)",
            ));
        }
        Ok(line)
    }
}

/// Server side of the status socket. Removes the socket when dropped, if it
/// is still the one this beacon bound.
#[derive(Debug)]
pub struct ServiceBeacon {
    socket: PathBuf,
    /// Device and inode of the bound socket.
    identity: (u64, u64),
    task: tokio::task::JoinHandle<()>,
}

impl ServiceBeacon {
    /// Start the beacon at [`ServiceLink::system`], only when the effective
    /// uid is 0. Every failure is logged and gives `None`: protection
    /// continues without a beacon. A non-root run binds nothing.
    // Two names for one lint: clippy 1.99 and later call it `unused_async_trait_impl`.
    #[cfg_attr(not(unix), allow(clippy::unused_async, clippy::unused_async_trait_impl))]
    pub async fn start(info: BeaconInfo, heartbeat: Heartbeat) -> Option<Self> {
        #[cfg(unix)]
        {
            if !nix::unistd::geteuid().is_root() {
                tracing::debug!("not root: no status socket");
                return None;
            }
            let link = ServiceLink::system();
            match unix::start(&link, info, heartbeat).await {
                Ok(beacon) => {
                    tracing::info!(socket = %beacon.socket.display(), "status socket ready");
                    Some(beacon)
                }
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                    tracing::warn!(
                        socket = %link.socket_path().display(),
                        "another instance holds the status socket; running without it"
                    );
                    None
                }
                Err(e) => {
                    tracing::error!(
                        dir = %link.dir.display(),
                        error = %e,
                        "status socket not started; protection continues without it"
                    );
                    None
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = (info, heartbeat);
            None
        }
    }

    /// Start the beacon at `link`, whatever the effective uid. The directory
    /// is created (mode 0755) if absent and must then be a directory owned by
    /// `link.owner_uid` and not writable by group or others
    /// ([`io::ErrorKind::PermissionDenied`] otherwise). A socket that answers
    /// connections belongs to another instance
    /// ([`io::ErrorKind::AddrInUse`]); any other one is replaced. Tests only
    /// (feature `test-hooks`).
    #[cfg(feature = "test-hooks")]
    #[cfg_attr(not(unix), allow(clippy::unused_async, clippy::unused_async_trait_impl))]
    pub async fn start_at(link: &ServiceLink, info: BeaconInfo, heartbeat: Heartbeat) -> io::Result<Self> {
        #[cfg(unix)]
        {
            unix::start(link, info, heartbeat).await
        }
        #[cfg(not(unix))]
        {
            let _ = (link, info, heartbeat);
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "the status socket is Unix only",
            ))
        }
    }

    /// Path of the bound socket.
    pub fn socket_path(&self) -> &Path {
        &self.socket
    }

    /// The bound socket with its recorded `(dev, ino)`, prepared for removal
    /// from the service's exit path (contract A29a addendum).
    #[cfg(unix)]
    pub fn exit_unlink(&self) -> io::Result<prx_sd_realtime::failsafe::ExitUnlink> {
        prx_sd_realtime::failsafe::ExitUnlink::with_identity(&self.socket, self.identity)
    }
}

impl Drop for ServiceBeacon {
    fn drop(&mut self) {
        self.task.abort();
        remove_if_ours(&self.socket, self.identity);
    }
}

#[cfg(unix)]
fn remove_if_ours(socket: &Path, identity: (u64, u64)) {
    use std::os::unix::fs::MetadataExt as _;
    match std::fs::symlink_metadata(socket) {
        Ok(meta) if (meta.dev(), meta.ino()) == identity => {
            if let Err(e) = std::fs::remove_file(socket) {
                tracing::warn!(socket = %socket.display(), error = %e, "could not remove the status socket");
            }
        }
        _ => {}
    }
}

#[cfg(not(unix))]
const fn remove_if_ours(_socket: &Path, _identity: (u64, u64)) {}

/// The client: what the service socket at `link` proves for `data_dir`.
#[cfg_attr(not(unix), allow(clippy::unused_async))]
pub async fn probe(link: &ServiceLink, data_dir: &Path) -> SystemService {
    #[cfg(unix)]
    {
        tokio::time::timeout(PROBE_DEADLINE, unix::probe(link, data_dir))
            .await
            .unwrap_or(SystemService::Untrusted {
                reason: ServiceProofFailure::Timeout,
            })
    }
    #[cfg(not(unix))]
    {
        let _ = (link, data_dir);
        SystemService::Unsupported
    }
}

#[cfg(unix)]
mod unix {
    use std::fs::{self, Metadata};
    use std::io;
    use std::os::unix::fs::{DirBuilderExt as _, FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
    use std::path::Path;
    use std::sync::Arc;

    use chrono::Utc;
    use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::Semaphore;

    use super::{
        BeaconInfo, CONNECTION_DEADLINE, Heartbeat, MAGIC, MAX_CONNECTIONS, MAX_HEARTBEAT_AGE_SECS, PROBE_DEADLINE,
        PROTO, REPLY_MAX, REQUEST, REQUEST_MAX, Reply, ServiceBeacon, ServiceLink, ServiceProof, ServiceProofFailure,
        SystemService,
    };
    use crate::path::SdkPath;

    /// A directory, not a link, owned by `owner` and closed to writes by
    /// group and others.
    pub(super) fn dir_trusted(meta: &Metadata, owner: u32) -> bool {
        meta.file_type().is_dir() && meta.uid() == owner && meta.mode() & 0o022 == 0
    }

    /// A socket, not a link, owned by `owner`.
    pub(super) fn socket_trusted(meta: &Metadata, owner: u32) -> bool {
        meta.file_type().is_socket() && meta.uid() == owner
    }

    // -----------------------------------------------------------------------
    // Server
    // -----------------------------------------------------------------------

    struct State {
        template: Reply,
        heartbeat: Heartbeat,
    }

    impl State {
        fn reply(&self) -> io::Result<Vec<u8>> {
            let mut reply = self.template.clone();
            reply.heartbeat_age_secs = self.heartbeat.reported_age_secs_at(std::time::Instant::now());
            reply.encode()
        }
    }

    pub(super) async fn start(link: &ServiceLink, info: BeaconInfo, heartbeat: Heartbeat) -> io::Result<ServiceBeacon> {
        let data_dir = tokio::fs::canonicalize(&info.data_dir).await?;
        let data_dir = data_dir
            .to_str()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "data directory path is not UTF-8"))?
            .to_owned();
        let mut template = Reply {
            magic: MAGIC.to_owned(),
            proto: PROTO,
            pid: u32::MAX,
            started_at: Utc::now(),
            heartbeat_age_secs: u64::MAX,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            data_dir,
            watching: u32::MAX,
            backend: info.backend.as_str().to_owned(),
        };
        // Refuse at start, not on every request, a reply that cannot fit.
        template.encode()?;
        template.pid = std::process::id();
        template.watching = info.watching;

        prepare_dir(&link.dir, link.owner_uid)?;
        let socket = link.socket_path();
        claim(&socket).await?;
        let listener = UnixListener::bind(&socket)?;
        // Status is readable by every local user; nothing it returns is secret.
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o666))?;
        let meta = fs::symlink_metadata(&socket)?;
        let identity = (meta.dev(), meta.ino());
        let state = Arc::new(State { template, heartbeat });
        let task = tokio::spawn(accept_loop(listener, state));
        Ok(ServiceBeacon { socket, identity, task })
    }

    /// Create the directory if absent (mode 0755), then require it trusted.
    fn prepare_dir(dir: &Path, owner: u32) -> io::Result<()> {
        match fs::symlink_metadata(dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => match fs::DirBuilder::new().mode(0o755).create(dir) {
                // The mode passed to mkdir is narrowed by the umask.
                Ok(()) => fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?,
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            },
            Err(e) => return Err(e),
            Ok(_) => {}
        }
        if dir_trusted(&fs::symlink_metadata(dir)?, owner) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "status directory is not a directory of the expected owner closed to group and others",
            ))
        }
    }

    /// Make way for a new socket: a socket that accepts a connection belongs
    /// to another instance; anything else at the name is removed.
    async fn claim(socket: &Path) -> io::Result<()> {
        match fs::symlink_metadata(socket) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
            Ok(_) => {}
        }
        if let Ok(Ok(_)) = tokio::time::timeout(PROBE_DEADLINE, UnixStream::connect(socket)).await {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                "another instance serves the status socket",
            ));
        }
        match fs::remove_file(socket) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    async fn accept_loop(listener: UnixListener, state: Arc<State>) {
        let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        loop {
            let stream = match listener.accept().await {
                Ok((stream, _)) => stream,
                Err(e) => {
                    tracing::warn!(error = %e, "status socket: accept failed");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            };
            // All slots taken: close this connection at once.
            let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let _ = tokio::time::timeout(CONNECTION_DEADLINE, answer(stream, &state)).await;
                drop(permit);
            });
        }
    }

    /// Read at most 32 bytes up to the first newline; answer only the exact
    /// request line, close without a reply otherwise.
    async fn answer(mut stream: UnixStream, state: &State) -> io::Result<()> {
        let mut line = Vec::with_capacity(REQUEST.len());
        BufReader::new((&mut stream).take(REQUEST_MAX))
            .read_until(b'\n', &mut line)
            .await?;
        if line != REQUEST {
            return Ok(());
        }
        let reply = state.reply()?;
        stream.write_all(&reply).await?;
        stream.shutdown().await
    }

    // -----------------------------------------------------------------------
    // Client
    // -----------------------------------------------------------------------

    const fn untrusted(reason: ServiceProofFailure) -> SystemService {
        SystemService::Untrusted { reason }
    }

    /// The check order of the plan, each step failing closed. The caller
    /// bounds the whole call by the probe deadline.
    pub(super) async fn probe(link: &ServiceLink, data_dir: &Path) -> SystemService {
        match tokio::fs::symlink_metadata(&link.dir).await {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return SystemService::Absent,
            Err(_) => return untrusted(ServiceProofFailure::DirectoryNotTrusted),
            Ok(meta) if !dir_trusted(&meta, link.owner_uid) => {
                return untrusted(ServiceProofFailure::DirectoryNotTrusted);
            }
            Ok(_) => {}
        }
        let socket = link.socket_path();
        match tokio::fs::symlink_metadata(&socket).await {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return SystemService::Absent,
            Err(_) => return untrusted(ServiceProofFailure::SocketNotTrusted),
            Ok(meta) if !socket_trusted(&meta, link.owner_uid) => {
                return untrusted(ServiceProofFailure::SocketNotTrusted);
            }
            Ok(_) => {}
        }
        let mut stream = match UnixStream::connect(&socket).await {
            Ok(stream) => stream,
            // A stale socket left by a crashed service.
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => return SystemService::Absent,
            Err(_) => return untrusted(ServiceProofFailure::ConnectFailed),
        };
        let Ok(cred) = stream.peer_cred() else {
            return untrusted(ServiceProofFailure::PeerNotRoot);
        };
        if cred.uid() != link.peer_uid {
            return untrusted(ServiceProofFailure::PeerNotRoot);
        }
        let Some(reply) = exchange(&mut stream).await else {
            return untrusted(ServiceProofFailure::BadReply);
        };
        if reply.magic != MAGIC || reply.proto != PROTO {
            return untrusted(ServiceProofFailure::BadReply);
        }
        if let Some(peer_pid) = cred.pid()
            && u32::try_from(peer_pid).ok() != Some(reply.pid)
        {
            return untrusted(ServiceProofFailure::PeerPidMismatch);
        }
        if reply.heartbeat_age_secs > MAX_HEARTBEAT_AGE_SECS {
            return untrusted(ServiceProofFailure::Stalled);
        }
        let ours = tokio::fs::canonicalize(data_dir).await.ok();
        let data_dir_matches = ours.is_some_and(|ours| ours.as_os_str() == std::ffi::OsStr::new(&reply.data_dir));
        SystemService::Verified(ServiceProof {
            pid: reply.pid,
            started_at: reply.started_at,
            version: reply.version,
            data_dir: SdkPath::from(std::path::PathBuf::from(reply.data_dir)),
            data_dir_matches,
            watching: reply.watching,
            backend: reply.backend,
        })
    }

    /// Send the request and read one reply of at most 1 KiB; `None` for a
    /// failed exchange, an oversize reply or one that does not parse.
    async fn exchange(stream: &mut UnixStream) -> Option<Reply> {
        stream.write_all(REQUEST).await.ok()?;
        let mut bytes = Vec::with_capacity(REPLY_MAX);
        let cap = u64::try_from(REPLY_MAX).unwrap_or(u64::MAX).saturating_add(1);
        stream.take(cap).read_to_end(&mut bytes).await.ok()?;
        if bytes.len() > REPLY_MAX {
            return None;
        }
        let line = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
        serde_json::from_slice(line).ok()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use std::time::{Duration, Instant};

    use prx_sd_realtime::liveness::source_liveness;

    use super::Heartbeat;

    const SEC: Duration = Duration::from_secs(1);

    #[test]
    fn heartbeat_reports_older_of_loop_and_source() {
        // Source older: stamped, then the loop stamps 1.1 s later.
        let (stamp, source) = source_liveness(true);
        let heartbeat = Heartbeat::with_source(source.clone());
        stamp.stamp();
        std::thread::sleep(Duration::from_millis(1100));
        heartbeat.stamp();
        let now = Instant::now() + 40 * SEC;
        let source_age = source.age_ms_at(now).unwrap();
        let loop_only = Heartbeat::new();
        assert_eq!(heartbeat.reported_age_ms_at(now), source_age);
        assert!(
            heartbeat.reported_age_secs_at(now) >= 41,
            "{}",
            heartbeat.reported_age_secs_at(now)
        );
        assert!(loop_only.reported_age_secs_at(now) <= 40);

        // Loop older: the source stamps after the loop.
        let (stamp, source) = source_liveness(true);
        let heartbeat = Heartbeat::with_source(source);
        std::thread::sleep(Duration::from_millis(1100));
        stamp.stamp();
        let now = Instant::now() + 40 * SEC;
        assert!(heartbeat.reported_age_secs_at(now) >= 41);

        // A death-only source adds nothing while alive.
        let (_notify_stamp, notify_source) = source_liveness(false);
        let heartbeat = Heartbeat::with_source(notify_source);
        assert_eq!(heartbeat.reported_age_secs_at(Instant::now()), 0);
        assert!(heartbeat.reported_age_secs_at(Instant::now() + 31 * SEC) >= 31);
        drop(stamp);
    }

    #[test]
    fn heartbeat_reports_dead_source_as_max_age() {
        let (stamp, source) = source_liveness(false);
        let heartbeat = Heartbeat::with_source(source);
        assert_eq!(heartbeat.reported_age_secs_at(Instant::now()), 0);
        drop(stamp);
        heartbeat.stamp();
        assert_eq!(heartbeat.reported_age_secs_at(Instant::now()), u64::MAX);
        assert_eq!(heartbeat.reported_age_ms_at(Instant::now()), u64::MAX);
    }

    #[test]
    fn heartbeat_hold_keeps_loop_fresh_and_is_capped() {
        let heartbeat = Heartbeat::new();
        heartbeat.hold(Duration::from_secs(60));
        assert_eq!(heartbeat.reported_age_secs_at(Instant::now() + 59 * SEC), 0);
        let after = heartbeat.reported_age_secs_at(Instant::now() + 95 * SEC);
        assert!((34..=35).contains(&after), "{after}");

        // A 10 min hold counts as 120 s.
        heartbeat.hold(Duration::from_secs(600));
        assert_eq!(heartbeat.reported_age_secs_at(Instant::now() + 119 * SEC), 0);
        let capped = heartbeat.reported_age_secs_at(Instant::now() + 150 * SEC);
        assert!((29..=30).contains(&capped), "{capped}");

        // The next stamp ends the hold.
        heartbeat.hold(Duration::from_secs(60));
        heartbeat.stamp();
        assert!(heartbeat.reported_age_secs_at(Instant::now() + 31 * SEC) >= 31);
    }

    #[test]
    fn heartbeat_loop_age_is_hold_aware_and_ignores_source() {
        let (stamp, source) = source_liveness(true);
        let heartbeat = Heartbeat::with_source(source);
        drop(stamp);
        assert!(heartbeat.loop_age_ms() < 1000);
        heartbeat.hold(Duration::from_secs(60));
        assert_eq!(heartbeat.loop_age_ms_at(Instant::now() + 59 * SEC), 0);
        assert!(heartbeat.loop_age_ms_at(Instant::now() + 70 * SEC) >= 9_000);
    }

    #[test]
    fn heartbeat_hold_never_hides_dead_or_stale_source() {
        // Stale: an idle-stamping source that stopped stamping.
        let (stamp, source) = source_liveness(true);
        let heartbeat = Heartbeat::with_source(source);
        heartbeat.hold(Duration::from_secs(120));
        assert!(heartbeat.reported_age_secs_at(Instant::now() + 40 * SEC) >= 40);

        // Dead.
        heartbeat.hold(Duration::from_secs(120));
        drop(stamp);
        assert_eq!(heartbeat.reported_age_secs_at(Instant::now()), u64::MAX);
    }
}
