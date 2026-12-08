//! `probe-egress` (design 3.3).
//!
//! TCP connection attempts that the VM's egress filter must drop, and at least one
//! that must succeed, so the filter is not simply blocking everything.
//!
//! A `--deny` target passes only when the attempt times out or the network is unreachable: a refusal means a
//! packet reached the target, so the filter did not drop it. An `--allow` target passes when it connects.
//! The preflight reads the drop-rule counters separately.

use std::io;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// The result of one attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Attempt {
    Open,
    Refused,
    Timeout,
    Unreachable,
    Error,
}

impl Attempt {
    pub const fn word(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Refused => "refused",
            Self::Timeout => "timeout",
            Self::Unreachable => "unreachable",
            Self::Error => "error",
        }
    }
}

/// One `host:port` target. Deny targets must be literal IPv4 addresses (no DNS); allow targets may be names.
pub fn parse_targets(list: &str, literal_only: bool) -> Option<Vec<String>> {
    let items: Vec<String> = list.split(',').filter(|s| !s.is_empty()).map(str::to_owned).collect();
    let ok = !items.is_empty()
        && items.len() <= 64
        && items.iter().all(|t| {
            t.len() <= 255
                && t.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
                && (!literal_only || t.parse::<SocketAddr>().is_ok_and(|a| a.is_ipv4()))
        });
    ok.then_some(items)
}

fn classify(e: &io::Error) -> Attempt {
    match e.kind() {
        io::ErrorKind::ConnectionRefused => Attempt::Refused,
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Attempt::Timeout,
        io::ErrorKind::NetworkUnreachable | io::ErrorKind::HostUnreachable => Attempt::Unreachable,
        _ => Attempt::Error,
    }
}

/// Attempts one TCP connection.
pub fn attempt(target: &str, timeout: Duration) -> Attempt {
    let Ok(mut addrs) = target.to_socket_addrs() else {
        return Attempt::Error;
    };
    let Some(addr) = addrs.find(SocketAddr::is_ipv4) else {
        return Attempt::Error;
    };
    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(_) => Attempt::Open,
        Err(e) => classify(&e),
    }
}

/// Runs the probe; returns the report lines and whether every target behaved.
pub fn probe(deny: &[String], allow: &[String], timeout: Duration) -> (Vec<String>, bool) {
    let mut lines = Vec::new();
    let mut pass = true;
    for t in deny {
        let a = attempt(t, timeout);
        let ok = matches!(a, Attempt::Timeout | Attempt::Unreachable);
        pass &= ok;
        lines.push(format!(
            "target={t} kind=deny result={} pass={}",
            a.word(),
            if ok { "yes" } else { "no" }
        ));
    }
    for t in allow {
        let a = attempt(t, timeout);
        let ok = a == Attempt::Open;
        pass &= ok;
        lines.push(format!(
            "target={t} kind=allow result={} pass={}",
            a.word(),
            if ok { "yes" } else { "no" }
        ));
    }
    lines.push(format!("egress={}", if pass { "pass" } else { "fail" }));
    (lines, pass)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_classifies_open_and_refused() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let open = listener.local_addr().unwrap().to_string();
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().to_string()
        };
        let t = Duration::from_secs(2);
        assert_eq!(attempt(&open, t), Attempt::Open);
        assert_eq!(attempt(&closed, t), Attempt::Refused);
        // A refused deny target fails the probe: the packet reached its target.
        let (lines, pass) = probe(&[closed], std::slice::from_ref(&open), t);
        assert!(!pass);
        assert_eq!(lines.last().map(String::as_str), Some("egress=fail"));
        let (_, pass) = probe(&[], &[open], t);
        assert!(pass);
        assert!(parse_targets("10.0.0.1:80,192.168.1.1:22", true).is_some());
        assert!(parse_targets("example.com:80", true).is_none());
        assert!(parse_targets("1.1.1.1:443;rm", false).is_none());
        assert!(parse_targets("", false).is_none());
    }
}
