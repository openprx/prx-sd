//! The service manager's notification socket (`sd_notify(3)`): readiness
//! and the watchdog keep-alive of the shipped unit (`Type=notify`,
//! `WatchdogSec=`; B0-L8). Nothing is sent when systemd did not start the
//! process with a notification socket.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::path::Path;
use std::sync::OnceLock;

/// The socket and the address messages go to.
struct Notifier {
    socket: UnixDatagram,
    addr: SocketAddr,
    /// The unit has a watchdog for this process.
    watchdog: bool,
}

fn notifier() -> Option<&'static Notifier> {
    static NOTIFIER: OnceLock<Option<Notifier>> = OnceLock::new();
    NOTIFIER
        .get_or_init(|| {
            let target = std::env::var_os("NOTIFY_SOCKET")?;
            let usec = std::env::var("WATCHDOG_USEC").ok();
            let pid = std::env::var("WATCHDOG_PID").ok();
            open(&target, usec.as_deref(), pid.as_deref(), std::process::id())
        })
        .as_ref()
}

fn open(target: &OsStr, watchdog_usec: Option<&str>, watchdog_pid: Option<&str>, pid: u32) -> Option<Notifier> {
    let addr = address(target.as_bytes())?;
    let socket = UnixDatagram::unbound().ok()?;
    // The watchdog is ours when it is set and names no other process.
    let watchdog = watchdog_usec.is_some_and(|v| v.parse::<u64>().is_ok_and(|n| n > 0))
        && watchdog_pid.is_none_or(|p| p.parse::<u32>().ok() == Some(pid));
    Some(Notifier { socket, addr, watchdog })
}

/// A path, or on Linux an abstract name written with a leading `@`.
fn address(target: &[u8]) -> Option<SocketAddr> {
    match target.first() {
        Some(b'/') => SocketAddr::from_pathname(Path::new(OsStr::from_bytes(target))).ok(),
        #[cfg(target_os = "linux")]
        Some(b'@') => {
            use std::os::linux::net::SocketAddrExt as _;
            SocketAddr::from_abstract_name(target.get(1..)?).ok()
        }
        _ => None,
    }
}

fn send(n: &Notifier, msg: &str) {
    if let Err(e) = n.socket.send_to_addr(msg.as_bytes(), &n.addr) {
        tracing::debug!("service manager not notified: {e}");
    }
}

/// The service is ready: default protection is attached and the monitor's
/// marks are in place.
pub fn ready() {
    if let Some(n) = notifier() {
        send(n, "READY=1\nSTATUS=protection active");
    }
}

/// The watchdog keep-alive; sent only while the service's own watchdog
/// finds the sources and the loop fresh.
pub fn watchdog() {
    if let Some(n) = notifier().filter(|n| n.watchdog) {
        send(n, "WATCHDOG=1");
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn notification_addresses() {
        assert!(address(b"/run/systemd/notify").is_some());
        assert!(address(b"relative").is_none());
        assert!(address(b"").is_none());
        #[cfg(target_os = "linux")]
        assert!(address(b"@/org/freedesktop/systemd1/notify").is_some());
    }

    #[test]
    fn the_watchdog_is_ours_only_when_it_names_us() {
        let t = OsStr::new("/run/systemd/notify");
        assert!(open(t, Some("60000000"), None, 7).unwrap().watchdog);
        assert!(open(t, Some("60000000"), Some("7"), 7).unwrap().watchdog);
        assert!(!open(t, Some("60000000"), Some("8"), 7).unwrap().watchdog);
        assert!(!open(t, Some("0"), None, 7).unwrap().watchdog);
        assert!(!open(t, None, None, 7).unwrap().watchdog);
    }

    #[test]
    fn readiness_reaches_the_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("notify");
        let server = UnixDatagram::bind(&path).unwrap();
        let n = open(path.as_os_str(), None, None, 1).unwrap();
        send(&n, "READY=1");
        let mut buf = [0u8; 64];
        let len = server.recv(&mut buf).unwrap();
        assert_eq!(buf.get(..len).unwrap(), b"READY=1");
    }
}
