//! DNS tunnelling refusal (design 4.4).
//!
//! For a governed tree with `TS_DOC_READ` and no remembered Allow, the sd
//! proxy refuses:
//!
//! - a query with a label longer than 52 bytes or a name longer than 150
//!   bytes;
//! - the 11th and later distinct names under one registrable domain within
//!   60 s;
//! - a `TXT`, `NULL` or `ANY` query to a domain outside the shipped allow
//!   list.
//!
//! The reply is `REFUSED` and a P1 prompt is raised: DNS is a send channel.
//! The guard keeps per-tree state only for trees it has seen query after a
//! document read, bounded in trees and names.

use std::collections::{HashMap, HashSet, VecDeque};

/// Longest label of an allowed query (bytes).
pub const MAX_LABEL: usize = 52;
/// Longest name of an allowed query (bytes, dotted form without the root).
pub const MAX_NAME: usize = 150;
/// Distinct names under one registrable domain allowed within [`WINDOW_MS`].
pub const MAX_NAMES_PER_DOMAIN: usize = 10;
/// The window of [`MAX_NAMES_PER_DOMAIN`].
pub const WINDOW_MS: u64 = 60_000;
/// Trees tracked at once; the oldest is forgotten past this.
const MAX_TREES: usize = 4096;
/// Registrable domains tracked per tree; past this the tree's oldest
/// domain is forgotten.
const MAX_DOMAINS_PER_TREE: usize = 256;

/// `TXT` (16).
pub const QTYPE_TXT: u16 = 16;
/// `NULL` (10).
pub const QTYPE_NULL: u16 = 10;
/// `ANY` (255).
pub const QTYPE_ANY: u16 = 255;

/// The shipped allow list for `TXT`, `NULL` and `ANY` queries after a document read.
///
/// `b0-tuning/dns.toml`, relaxing (S3), applies to governed trees. The
/// floor is empty: a program that read documents has no ordinary need to
/// fetch text records; entries are registrable domains, and the tuning file
/// may add to them ([`TunnelGuard::with_txt_allow`]).
pub const SHIPPED_TXT_ALLOW: &[&str] = &[];

/// Why a query was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelReason {
    /// A label longer than [`MAX_LABEL`].
    LongLabel { len: usize },
    /// A name longer than [`MAX_NAME`].
    LongName { len: usize },
    /// More than [`MAX_NAMES_PER_DOMAIN`] distinct names under `domain`.
    TooManyNames { domain: String },
    /// A `TXT`, `NULL` or `ANY` query outside the allow list.
    RecordType { qtype: u16 },
}

impl TunnelReason {
    /// A short stable tag for logs and the agent.
    pub const fn tag(&self) -> &'static str {
        match self {
            Self::LongLabel { .. } => "long-label",
            Self::LongName { .. } => "long-name",
            Self::TooManyNames { .. } => "many-names",
            Self::RecordType { .. } => "record-type",
        }
    }
}

#[derive(Debug, Default)]
struct DomainWindow {
    /// (time, name) of each distinct name seen, oldest first.
    seen: VecDeque<(u64, String)>,
}

#[derive(Debug, Default)]
struct TreeWindow {
    domains: HashMap<String, DomainWindow>,
    order: VecDeque<String>,
    last_ms: u64,
}

/// Per-tree state of the tunnelling rule.
#[derive(Debug)]
pub struct TunnelGuard {
    trees: HashMap<u64, TreeWindow>,
    txt_allow: HashSet<String>,
}

impl Default for TunnelGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl TunnelGuard {
    /// A guard with the shipped allow list.
    pub fn new() -> Self {
        Self {
            trees: HashMap::new(),
            txt_allow: SHIPPED_TXT_ALLOW.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    /// Adds registrable domains to the `TXT` allow list (the tuning file
    /// may only add).
    #[must_use]
    pub fn with_txt_allow<I, S>(mut self, extra: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.txt_allow.extend(
            extra
                .into_iter()
                .map(|s| normalise(s.as_ref()))
                .filter(|s| !s.is_empty()),
        );
        self
    }

    /// Checks one query of `tree` (which has `TS_DOC_READ` and no
    /// remembered Allow; the caller decides that) at `now_ms`. `name` is the
    /// question name, `qtype` its type. An allowed query is recorded in the
    /// tree's window; a refused one is not.
    pub fn check(&mut self, tree: u64, name: &str, qtype: u16, now_ms: u64) -> Result<(), TunnelReason> {
        let name = normalise(name);
        if let Some(len) = name.split('.').map(str::len).max()
            && len > MAX_LABEL
        {
            return Err(TunnelReason::LongLabel { len });
        }
        if name.len() > MAX_NAME {
            return Err(TunnelReason::LongName { len: name.len() });
        }
        let domain = registrable(&name);
        if matches!(qtype, QTYPE_TXT | QTYPE_NULL | QTYPE_ANY) && !self.txt_allow.contains(&domain) {
            return Err(TunnelReason::RecordType { qtype });
        }
        self.evict_trees(now_ms);
        let t = self.trees.entry(tree).or_default();
        t.last_ms = now_ms;
        if !t.domains.contains_key(&domain) {
            if t.order.len() >= MAX_DOMAINS_PER_TREE
                && let Some(old) = t.order.pop_front()
            {
                t.domains.remove(&old);
            }
            t.order.push_back(domain.clone());
        }
        let w = t.domains.entry(domain.clone()).or_default();
        while w
            .seen
            .front()
            .is_some_and(|(at, _)| now_ms.saturating_sub(*at) >= WINDOW_MS)
        {
            w.seen.pop_front();
        }
        if w.seen.iter().any(|(_, n)| *n == name) {
            return Ok(());
        }
        if w.seen.len() >= MAX_NAMES_PER_DOMAIN {
            return Err(TunnelReason::TooManyNames { domain });
        }
        w.seen.push_back((now_ms, name));
        Ok(())
    }

    /// Forgets a tree (it ended, or an Allow was remembered for it).
    pub fn forget(&mut self, tree: u64) {
        self.trees.remove(&tree);
    }

    /// Trees with state.
    pub fn tracked(&self) -> usize {
        self.trees.len()
    }

    fn evict_trees(&mut self, now_ms: u64) {
        if self.trees.len() < MAX_TREES {
            return;
        }
        // Windows older than WINDOW_MS carry nothing; drop them first, then
        // the least recently active tree.
        self.trees.retain(|_, t| now_ms.saturating_sub(t.last_ms) < WINDOW_MS);
        if self.trees.len() >= MAX_TREES
            && let Some(oldest) = self.trees.iter().min_by_key(|(_, t)| t.last_ms).map(|(k, _)| *k)
        {
            self.trees.remove(&oldest);
        }
    }
}

/// Lower case, no trailing root dot.
fn normalise(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

/// The registrable domain of `name` by the public suffix list; the last two
/// labels when the list has no answer (an unknown suffix), or the name
/// itself when it has fewer.
pub fn registrable(name: &str) -> String {
    let name = normalise(name);
    if let Some(d) = psl::domain_str(&name) {
        return d.to_owned();
    }
    let labels: Vec<&str> = name.rsplitn(3, '.').collect();
    match labels.as_slice() {
        [tld, sld, ..] => format!("{sld}.{tld}"),
        _ => name,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;

    const A: u16 = 1;

    #[test]
    fn registrable_domains_follow_the_suffix_list() {
        assert_eq!(registrable("a.b.example.com"), "example.com");
        assert_eq!(registrable("x.example.co.uk."), "example.co.uk");
        assert_eq!(registrable("Deep.Sub.Example.ORG"), "example.org");
        assert_eq!(
            registrable("a.b.c.internal-unknown-tld-xyz"),
            "c.internal-unknown-tld-xyz"
        );
        assert_eq!(registrable("localhost"), "localhost");
    }

    #[test]
    fn ordinary_lookups_pass() {
        let mut g = TunnelGuard::new();
        for (i, n) in [
            "www.example.com",
            "api.example.com",
            "cdn.example.net",
            "www.example.com",
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(g.check(1, n, A, i as u64), Ok(()), "{n}");
        }
        assert_eq!(g.check(1, "example.com", 28, 10), Ok(()), "AAAA");
    }

    #[test]
    fn long_labels_and_names_are_refused() {
        let mut g = TunnelGuard::new();
        let label52 = "a".repeat(52);
        assert_eq!(g.check(1, &format!("{label52}.example.com"), A, 0), Ok(()));
        let label53 = "a".repeat(53);
        assert_eq!(
            g.check(1, &format!("{label53}.example.com"), A, 0),
            Err(TunnelReason::LongLabel { len: 53 })
        );
        let long = format!("{}.example.com", ["abcdefghij"; 14].join("."));
        assert!(long.len() > 150);
        assert!(matches!(g.check(1, &long, A, 0), Err(TunnelReason::LongName { .. })));
    }

    /// Design 10.2 `n_dns_tunnel_pattern_refused_after_doc_read`, the
    /// distinct-name rule.
    #[test]
    fn eleventh_distinct_name_in_a_minute_is_refused() {
        let mut g = TunnelGuard::new();
        for i in 0..10 {
            assert_eq!(g.check(7, &format!("c{i}.exfil.example"), A, 1000 + i), Ok(()));
        }
        // Repeats of a seen name are not new names.
        assert_eq!(g.check(7, "c3.exfil.example", A, 2000), Ok(()));
        assert_eq!(
            g.check(7, "c10.exfil.example", A, 2001),
            Err(TunnelReason::TooManyNames {
                domain: "exfil.example".to_owned()
            })
        );
        // Another tree has its own window.
        assert_eq!(g.check(8, "c10.exfil.example", A, 2002), Ok(()));
        // Once the first names age out, new names pass again.
        assert_eq!(g.check(7, "c11.exfil.example", A, 1000 + WINDOW_MS + 1), Ok(()));
    }

    #[test]
    fn txt_null_any_need_the_allow_list() {
        let mut g = TunnelGuard::new();
        for q in [QTYPE_TXT, QTYPE_NULL, QTYPE_ANY] {
            assert_eq!(
                g.check(1, "x.example.com", q, 0),
                Err(TunnelReason::RecordType { qtype: q })
            );
        }
        let mut g = TunnelGuard::new().with_txt_allow(["Example.com."]);
        assert_eq!(g.check(1, "x.example.com", QTYPE_TXT, 0), Ok(()));
        assert!(g.check(1, "x.example.net", QTYPE_TXT, 0).is_err());
    }

    #[test]
    fn forget_clears_a_tree() {
        let mut g = TunnelGuard::new();
        g.check(3, "a.example.com", A, 0).unwrap();
        assert_eq!(g.tracked(), 1);
        g.forget(3);
        assert_eq!(g.tracked(), 0);
    }

    #[test]
    fn tags_are_stable() {
        assert_eq!(TunnelReason::LongLabel { len: 1 }.tag(), "long-label");
        assert_eq!(TunnelReason::RecordType { qtype: 16 }.tag(), "record-type");
    }
}
