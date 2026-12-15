//! Log lines without personal data (design S5): when `sd` logs to the
//! system journal, which every member of `adm` reads (on Ubuntu the first
//! user is one), file paths in the homes, temporary and removable locations
//! are cut to their first component, and host and domain names are left
//! out. What default protection refused, stopped or restored, with full
//! paths, is in the root-only audit store and in the user's own notices.
//! `PRX_SD_LOG_PATHS=1` in the service's environment keeps them, for an
//! administrator who debugs.

use std::fmt;

use tracing::field::Field;
use tracing_subscriber::fmt::format::Writer;

/// Where personal files live: a path below one of these is cut to it.
const PERSONAL: &[&str] = &[
    "/home/",
    "/root/",
    "/run/user/",
    "/tmp/",
    "/var/tmp/",
    "/dev/shm/",
    "/media/",
    "/mnt/",
    "/run/media/",
];

/// Fields whose whole value is personal (network peers).
const PEERS: &[&str] = &["host", "domain", "qname", "peer", "url"];

/// Whether logging goes to the journal and paths are to be cut.
pub fn wanted() -> bool {
    std::env::var_os("JOURNAL_STREAM").is_some() && std::env::var_os("PRX_SD_LOG_PATHS").is_none_or(|v| v != "1")
}

/// Formats one field of a log line with personal data cut.
pub fn field(w: &mut Writer<'_>, f: &Field, value: &dyn fmt::Debug) -> fmt::Result {
    let text = format!("{value:?}");
    if f.name() == "message" {
        return w.write_str(&cut(&text));
    }
    if PEERS.contains(&f.name()) {
        return write!(w, "{}=<peer>", f.name());
    }
    write!(w, "{}={}", f.name(), cut(&text))
}

/// `text` with every personal path cut after its location
/// (`/home/alice/Documents/a.txt` becomes `/home/…`).
pub fn cut(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some((at, prefix)) = first_personal(rest) {
        let (before, from) = rest.split_at(at);
        out.push_str(before);
        out.push_str(prefix);
        out.push('…');
        let tail = from.get(prefix.len()..).unwrap_or("");
        let end = tail.find(ends_path).unwrap_or(tail.len());
        rest = tail.get(end..).unwrap_or("");
    }
    out.push_str(rest);
    out
}

/// The first personal path in `s` that starts a token: its offset and its
/// location prefix.
fn first_personal(s: &str) -> Option<(usize, &'static str)> {
    PERSONAL
        .iter()
        .filter_map(|p| {
            s.match_indices(p)
                .map(|(i, _)| i)
                .find(|&i| i == 0 || s.get(..i).and_then(|b| b.chars().next_back()).is_some_and(starts_path))
                .map(|i| (i, *p))
        })
        .min_by_key(|(i, p)| (*i, std::cmp::Reverse(p.len())))
}

/// A character after which a path may start.
const fn starts_path(c: char) -> bool {
    matches!(c, ' ' | '"' | '\'' | '(' | '[' | '=' | ':' | ',' | '`' | '<' | '\t')
}

/// A character that ends a path in a log line.
const fn ends_path(c: char) -> bool {
    matches!(c, ' ' | '"' | '\'' | ')' | ']' | ',' | '`' | '>' | '\t' | '\n')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn personal_paths_are_cut_to_their_location() {
        assert_eq!(cut("/home/alice/Documents/tax.pdf"), "/home/…");
        assert_eq!(
            cut("refused open of \"/home/alice/.ssh/id_ed25519\" by /tmp/x/run (pid 4)"),
            "refused open of \"/home/…\" by /tmp/… (pid 4)"
        );
        assert_eq!(
            cut("store at /var/tmp/a, then /run/user/1000/b"),
            "store at /var/tmp/…, then /run/user/…"
        );
        assert_eq!(cut("mount=/media/bob/USB: full"), "mount=/media/… full");
    }

    #[test]
    fn system_paths_and_inner_matches_stay() {
        assert_eq!(
            cut("/usr/bin/curl and /etc/prx-sd/audit"),
            "/usr/bin/curl and /etc/prx-sd/audit"
        );
        assert_eq!(cut("/sys/fs/bpf/prx-sd"), "/sys/fs/bpf/prx-sd");
        assert_eq!(
            cut("/srv/data/home/x"),
            "/srv/data/home/x",
            "not at the start of a path"
        );
        assert_eq!(cut("/var/tmpfoo/x"), "/var/tmpfoo/x");
        assert_eq!(cut(""), "");
    }

    #[test]
    fn the_longest_location_wins_where_two_start_together() {
        assert_eq!(cut("/run/media/carol/disk/x"), "/run/media/…");
    }
}
