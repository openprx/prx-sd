//! DNS filtering — blocks resolution of malicious domains.
//!
//! Two approaches:
//! 1. Hosts file injection: adds malicious domains to `/etc/hosts` pointing to `0.0.0.0`.
//! 2. Runtime check: provides a lookup function for the realtime monitor.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// Platform-specific default path to the hosts file.
const fn default_hosts_path() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        r"C:\Windows\System32\drivers\etc\hosts"
    }
    #[cfg(not(target_os = "windows"))]
    {
        "/etc/hosts"
    }
}

// ── Marker comment used to identify prx-sd entries in /etc/hosts ─────────────

/// Trailing comment on every hosts-file line this crate writes.
pub const HOSTS_MARKER: &str = "# prx-sd-dns-filter";

/// Longest list line the domain extraction looks at (longer lines are skipped).
const MAX_LIST_LINE_BYTES: usize = 2048;

/// Largest cached list file the domain extraction reads (larger files are skipped).
const MAX_LIST_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Most domains the extraction collects from all lists together.
pub const MAX_BLOCKED_DOMAINS: usize = 1_000_000;

/// Names that must never be redirected to `0.0.0.0` even when a list asks for it.
const NEVER_BLOCK: &[&str] = &["localhost.localdomain", "local", "broadcasthost"];

// ── Public types ─────────────────────────────────────────────────────────────

/// Verdict returned after checking a domain against the blocklist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsVerdict {
    /// Domain is safe (not in the blocklist).
    Allow,
    /// Domain is blocked.
    Blocked { domain: String, reason: String },
}

/// DNS filter that checks domain resolutions against a blocklist.
///
/// Domains are stored lowercase and without trailing dots.
pub struct DnsFilter {
    /// Blocked domains (lowercase, no trailing dot).
    blocked_domains: HashSet<String>,
    /// Whether hosts-file blocking is currently active.
    hosts_active: bool,
    /// Path to the hosts file (configurable for testing).
    hosts_path: PathBuf,
}

impl DnsFilter {
    /// Create a new, empty DNS filter.
    pub fn new() -> Self {
        Self {
            blocked_domains: HashSet::new(),
            hosts_active: false,
            hosts_path: PathBuf::from(default_hosts_path()),
        }
    }

    /// Load a blocklist from a text file.
    ///
    /// The file should contain one domain per line. Lines starting with `#`
    /// and empty lines are ignored. Domains are normalised to lowercase with
    /// trailing dots removed.
    pub fn load_blocklist(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read blocklist from {}", path.display()))?;

        let mut filter = Self::new();

        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            filter.add_domain(trimmed);
        }

        Ok(filter)
    }

    /// Add a domain to the blocklist.
    ///
    /// The domain is normalised: lowercased and trailing dots stripped.
    pub fn add_domain(&mut self, domain: &str) {
        let normalised = normalise_domain(domain);
        if !normalised.is_empty() {
            self.blocked_domains.insert(normalised);
        }
    }

    /// Remove a domain from the blocklist.
    pub fn remove_domain(&mut self, domain: &str) {
        let normalised = normalise_domain(domain);
        self.blocked_domains.remove(&normalised);
    }

    /// Check whether a domain should be blocked.
    ///
    /// Returns [`DnsVerdict::Blocked`] if the domain itself **or any parent
    /// domain** is in the blocklist.  For example, if `evil.com` is blocked,
    /// `sub.evil.com` will also be blocked.
    pub fn check(&self, domain: &str) -> DnsVerdict {
        let normalised = normalise_domain(domain);

        // Walk the domain and its parents: e.g. a.b.evil.com → b.evil.com → evil.com → com
        let mut candidate = normalised.as_str();
        loop {
            if self.blocked_domains.contains(candidate) {
                let reason = format!("matched blocklist entry: {candidate}");
                return DnsVerdict::Blocked {
                    domain: normalised,
                    reason,
                };
            }
            // Move to the parent domain.
            match candidate.find('.') {
                Some(pos) => candidate = &candidate[pos + 1..],
                None => break,
            }
        }

        DnsVerdict::Allow
    }

    /// Install hosts-file blocking by appending blocked domains to the hosts
    /// file as `0.0.0.0 <domain>`.
    ///
    /// Existing prx-sd entries (identified by [`HOSTS_MARKER`]) are removed
    /// first. **Requires root/admin privileges.**
    pub fn install_hosts_blocking(&mut self) -> Result<()> {
        self.install_hosts_blocking_at(&self.hosts_path.clone())
    }

    /// Internal implementation that accepts an explicit path (for testing).
    fn install_hosts_blocking_at(&mut self, hosts_path: &Path) -> Result<()> {
        let content =
            std::fs::read_to_string(hosts_path).with_context(|| format!("failed to read {}", hosts_path.display()))?;

        let mut lines: Vec<String> = content
            .lines()
            .filter(|line| !line.contains(HOSTS_MARKER))
            .map(String::from)
            .collect();

        // Append blocked domains.
        let mut sorted_domains: Vec<&String> = self.blocked_domains.iter().collect();
        sorted_domains.sort();

        for domain in sorted_domains {
            lines.push(format!("0.0.0.0 {domain} {HOSTS_MARKER}"));
        }

        // Ensure the file ends with a newline.
        let mut output = lines.join("\n");
        if !output.ends_with('\n') {
            output.push('\n');
        }

        std::fs::write(hosts_path, &output).with_context(|| format!("failed to write {}", hosts_path.display()))?;

        self.hosts_active = true;
        Ok(())
    }

    /// Remove all prx-sd entries from the hosts file.
    ///
    /// **Requires root/admin privileges.**
    pub fn remove_hosts_blocking(&mut self) -> Result<()> {
        self.remove_hosts_blocking_at(&self.hosts_path.clone())
    }

    /// Internal implementation with explicit path (for testing).
    fn remove_hosts_blocking_at(&mut self, hosts_path: &Path) -> Result<()> {
        let content =
            std::fs::read_to_string(hosts_path).with_context(|| format!("failed to read {}", hosts_path.display()))?;

        let lines: Vec<&str> = content.lines().filter(|line| !line.contains(HOSTS_MARKER)).collect();

        let mut output = lines.join("\n");
        if !output.ends_with('\n') {
            output.push('\n');
        }

        std::fs::write(hosts_path, &output).with_context(|| format!("failed to write {}", hosts_path.display()))?;

        self.hosts_active = false;
        Ok(())
    }

    /// Build a filter from the filter lists cached under `<adblock_dir>/lists`.
    ///
    /// Takes the domain of every Adblock Plus rule of the form `||domain^` and
    /// of every hosts-format line (`0.0.0.0 domain` or `127.0.0.1 domain`).
    /// The lists are untrusted input: a domain is kept only when
    /// [`is_valid_block_domain`] accepts it, lines longer than 2 048 bytes and
    /// files larger than 64 MiB are skipped, symbolic links are not followed,
    /// and at most [`MAX_BLOCKED_DOMAINS`] domains are collected. A missing
    /// `lists` directory gives an empty filter.
    pub fn from_adblock_lists(adblock_dir: &Path) -> Result<Self> {
        let mut filter = Self::new();
        let lists_dir = adblock_dir.join("lists");
        let entries = match std::fs::read_dir(&lists_dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(filter),
            Err(e) => return Err(e).with_context(|| format!("failed to read {}", lists_dir.display())),
        };
        let mut files: Vec<PathBuf> = Vec::new();
        for entry in entries {
            let entry = entry.with_context(|| format!("failed to read {}", lists_dir.display()))?;
            if entry.file_type().is_ok_and(|t| t.is_file()) {
                files.push(entry.path());
            }
        }
        files.sort();
        for path in files {
            let Some(content) = read_list_file(&path) else {
                continue;
            };
            for line in content.lines() {
                if filter.blocked_domains.len() >= MAX_BLOCKED_DOMAINS {
                    tracing::warn!(
                        max = MAX_BLOCKED_DOMAINS,
                        "domain limit reached, ignoring the rest of the lists"
                    );
                    return Ok(filter);
                }
                if let Some(domain) = list_line_domain(line) {
                    filter.add_domain(domain);
                }
            }
        }
        Ok(filter)
    }

    /// The blocked domains in sorted order.
    pub fn domains_sorted(&self) -> Vec<&str> {
        let mut domains: Vec<&str> = self.blocked_domains.iter().map(String::as_str).collect();
        domains.sort_unstable();
        domains
    }

    /// Return the number of domains in the blocklist.
    pub fn domain_count(&self) -> usize {
        self.blocked_domains.len()
    }

    /// Return whether hosts-file blocking is currently active.
    pub const fn is_hosts_active(&self) -> bool {
        self.hosts_active
    }
}

impl Default for DnsFilter {
    fn default() -> Self {
        Self::new()
    }
}

// ── Helpers ──────────────────────────────────────────────────────────────────

/// Read a cached list file; `None` when it cannot be read or is too large.
fn read_list_file(path: &Path) -> Option<String> {
    use std::io::Read;
    let file = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_LIST_FILE_BYTES + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > MAX_LIST_FILE_BYTES {
        tracing::warn!(path = %path.display(), "filter list too large, skipped");
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// The candidate domain of one list line, before validation of the result.
fn list_line_domain(line: &str) -> Option<&str> {
    let line = line.trim();
    if line.is_empty() || line.len() > MAX_LIST_LINE_BYTES {
        return None;
    }
    if line.starts_with('!') || line.starts_with('#') || line.starts_with('[') {
        return None;
    }
    let candidate = if let Some(rest) = line.strip_prefix("||") {
        rest.strip_suffix('^')?
    } else if line.starts_with("0.0.0.0 ") || line.starts_with("127.0.0.1 ") {
        line.split_whitespace().nth(1)?
    } else {
        return None;
    };
    is_valid_block_domain(candidate).then_some(candidate)
}

/// Whether `domain` is safe to write into the hosts file as a blocked name.
///
/// Accepts only a fully qualified ASCII host name: at least two dot-separated
/// labels of letters, digits and hyphens (not starting or ending with a
/// hyphen, at most 63 bytes each), at most 253 bytes in all, and a last label
/// that is not all digits (so no IP addresses). A single trailing dot is
/// tolerated. Whitespace, control characters, wildcards, `#` and anything
/// else that could start a second field or comment in a hosts line are
/// rejected, as are a few special names such as `localhost.localdomain`.
pub fn is_valid_block_domain(domain: &str) -> bool {
    let name = domain.strip_suffix('.').unwrap_or(domain);
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    if NEVER_BLOCK.iter().any(|n| name.eq_ignore_ascii_case(n)) {
        return false;
    }
    let mut labels = 0usize;
    let mut last_all_digits = false;
    for label in name.split('.') {
        let bytes = label.as_bytes();
        let ok = !bytes.is_empty()
            && bytes.len() <= 63
            && bytes.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-');
        if !ok {
            return false;
        }
        last_all_digits = bytes.iter().all(u8::is_ascii_digit);
        labels += 1;
    }
    labels >= 2 && !last_all_digits
}

/// Normalise a domain: lowercase + strip trailing dot.
fn normalise_domain(domain: &str) -> String {
    let lower = domain.trim().to_ascii_lowercase();
    lower.strip_suffix('.').unwrap_or(&lower).to_string()
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn exact_domain_is_blocked() {
        let mut filter = DnsFilter::new();
        filter.add_domain("evil.com");

        assert_eq!(
            filter.check("evil.com"),
            DnsVerdict::Blocked {
                domain: "evil.com".into(),
                reason: "matched blocklist entry: evil.com".into(),
            }
        );
    }

    #[test]
    fn subdomain_of_blocked_domain_is_blocked() {
        let mut filter = DnsFilter::new();
        filter.add_domain("evil.com");

        let verdict = filter.check("sub.evil.com");
        assert!(matches!(verdict, DnsVerdict::Blocked { .. }));

        let verdict = filter.check("deep.sub.evil.com");
        assert!(matches!(verdict, DnsVerdict::Blocked { .. }));
    }

    #[test]
    fn unrelated_domain_is_allowed() {
        let mut filter = DnsFilter::new();
        filter.add_domain("evil.com");

        assert_eq!(filter.check("good.com"), DnsVerdict::Allow);
        assert_eq!(filter.check("notevil.com"), DnsVerdict::Allow);
    }

    #[test]
    fn domain_normalisation() {
        let mut filter = DnsFilter::new();
        filter.add_domain("EVIL.COM.");

        // Should match regardless of case or trailing dot.
        assert!(matches!(filter.check("evil.com"), DnsVerdict::Blocked { .. }));
        assert!(matches!(filter.check("Evil.Com."), DnsVerdict::Blocked { .. }));
    }

    #[test]
    fn add_and_remove_domain() {
        let mut filter = DnsFilter::new();
        filter.add_domain("malware.net");
        assert_eq!(filter.domain_count(), 1);
        assert!(matches!(filter.check("malware.net"), DnsVerdict::Blocked { .. }));

        filter.remove_domain("malware.net");
        assert_eq!(filter.domain_count(), 0);
        assert_eq!(filter.check("malware.net"), DnsVerdict::Allow);
    }

    #[test]
    fn empty_domain_ignored() {
        let mut filter = DnsFilter::new();
        filter.add_domain("");
        filter.add_domain("   ");
        assert_eq!(filter.domain_count(), 0);
    }

    #[test]
    fn load_blocklist_from_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let blocklist_path = dir.path().join("blocklist.txt");

        {
            let mut f = std::fs::File::create(&blocklist_path).expect("create");
            writeln!(f, "# comment line").expect("write");
            writeln!(f).expect("write");
            writeln!(f, "bad-domain.com").expect("write");
            writeln!(f, "ANOTHER-BAD.ORG").expect("write");
            writeln!(f, "  spaced.net  ").expect("write");
        }

        let filter = DnsFilter::load_blocklist(&blocklist_path).expect("load");
        assert_eq!(filter.domain_count(), 3);
        assert!(matches!(filter.check("bad-domain.com"), DnsVerdict::Blocked { .. }));
        assert!(matches!(filter.check("another-bad.org"), DnsVerdict::Blocked { .. }));
        assert!(matches!(filter.check("spaced.net"), DnsVerdict::Blocked { .. }));
        assert_eq!(filter.check("safe.com"), DnsVerdict::Allow);
    }

    #[test]
    fn load_blocklist_missing_file() {
        let result = DnsFilter::load_blocklist(Path::new("/nonexistent/blocklist.txt"));
        assert!(result.is_err());
    }

    #[test]
    fn install_and_remove_hosts_blocking() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hosts_path = dir.path().join("hosts");

        // Write a minimal initial hosts file.
        std::fs::write(&hosts_path, "127.0.0.1 localhost\n::1 localhost\n").expect("write hosts");

        let mut filter = DnsFilter::new();
        filter.add_domain("evil.com");
        filter.add_domain("malware.net");

        // Install blocking.
        filter.install_hosts_blocking_at(&hosts_path).expect("install");
        assert!(filter.is_hosts_active());

        let content = std::fs::read_to_string(&hosts_path).expect("read");
        assert!(content.contains("127.0.0.1 localhost"));
        assert!(content.contains("0.0.0.0 evil.com # prx-sd-dns-filter"));
        assert!(content.contains("0.0.0.0 malware.net # prx-sd-dns-filter"));

        // Remove blocking.
        filter.remove_hosts_blocking_at(&hosts_path).expect("remove");
        assert!(!filter.is_hosts_active());

        let content = std::fs::read_to_string(&hosts_path).expect("read");
        assert!(content.contains("127.0.0.1 localhost"));
        assert!(!content.contains("prx-sd-dns-filter"));
    }

    #[test]
    fn install_hosts_is_idempotent() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hosts_path = dir.path().join("hosts");

        std::fs::write(&hosts_path, "127.0.0.1 localhost\n").expect("write");

        let mut filter = DnsFilter::new();
        filter.add_domain("evil.com");

        // Install twice.
        filter.install_hosts_blocking_at(&hosts_path).expect("install 1");
        filter.install_hosts_blocking_at(&hosts_path).expect("install 2");

        let content = std::fs::read_to_string(&hosts_path).expect("read");
        // Should only have one entry for evil.com, not two.
        let count = content.matches("evil.com").count();
        assert_eq!(count, 1, "expected exactly one entry, found {count}");
    }

    #[test]
    fn default_trait() {
        let filter = DnsFilter::default();
        assert_eq!(filter.domain_count(), 0);
        assert!(!filter.is_hosts_active());
    }

    #[test]
    fn domain_validation_accepts_plain_names_only() {
        for ok in [
            "evil.com",
            "a-b.example.org",
            "x1.y2.z3.co",
            "EVIL.com.",
            "xn--80ak6aa92e.com",
        ] {
            assert!(is_valid_block_domain(ok), "{ok}");
        }
        for bad in [
            "",
            "com",
            "localhost",
            "localhost.localdomain",
            "0.0.0.0",
            "127.0.0.1",
            "evil.com extra",
            "evil.com\t# x",
            "evil.com\nbad.com",
            "evil.com\u{1b}[31m",
            "*.evil.com",
            "evil.com#c",
            "-evil.com",
            "evil-.com",
            "a..com",
            ".com",
            "evil.com/path",
            "\u{e9}vil.com",
        ] {
            assert!(!is_valid_block_domain(bad), "{bad:?}");
        }
        assert!(!is_valid_block_domain(&format!("{}.com", "a".repeat(64))));
        assert!(!is_valid_block_domain(&format!(
            "{}.com",
            vec!["a".repeat(60); 5].join(".")
        )));
    }

    #[test]
    fn from_adblock_lists_extracts_and_validates() {
        let dir = tempfile::tempdir().unwrap();
        let lists = dir.path().join("lists");
        std::fs::create_dir_all(&lists).unwrap();
        let long = format!("||{}.com^", "a".repeat(3000));
        std::fs::write(
            lists.join("a.txt"),
            format!(
                "[Adblock Plus 2.0]\n! comment\n# c\n||Evil.COM^\n||bad.com^$third-party\n||x.com^extra\n\
                 ||with space.com^\n0.0.0.0 hosts.example.net # tail\n127.0.0.1 localhost\n0.0.0.0 0.0.0.0\n\
                 0.0.0.0 a.com b.com\n{long}\n||inject.com\n0.0.0.0 x.com\r\n"
            ),
        )
        .unwrap();
        std::fs::write(lists.join("b.txt"), "||second.org^\n").unwrap();
        let filter = DnsFilter::from_adblock_lists(dir.path()).unwrap();
        assert_eq!(
            filter.domains_sorted(),
            vec!["a.com", "evil.com", "hosts.example.net", "second.org", "x.com"]
        );
    }

    #[test]
    fn from_adblock_lists_missing_dir_is_empty() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(DnsFilter::from_adblock_lists(dir.path()).unwrap().domain_count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn from_adblock_lists_does_not_follow_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let lists = dir.path().join("lists");
        std::fs::create_dir_all(&lists).unwrap();
        let outside = dir.path().join("outside.txt");
        std::fs::write(&outside, "||linked.com^\n").unwrap();
        std::os::unix::fs::symlink(&outside, lists.join("l.txt")).unwrap();
        assert_eq!(DnsFilter::from_adblock_lists(dir.path()).unwrap().domain_count(), 0);
    }
}
