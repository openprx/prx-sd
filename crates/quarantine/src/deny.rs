//! The restore deny list: locations a restore never writes into, whatever
//! the options and whoever the caller.
//!
//! Evaluated three times per restore (P002 batch 1e design 2.4):
//!
//! 1. by name on the absolute path as requested, before the file system is
//!    touched ([`DenyList::denies_by_name`]);
//! 2. by identity on the directories the descriptor walk opened, from `/`
//!    down, the deepest matching rule deciding ([`DenyList::denies_by_identity`]);
//! 3. by name on the physical path the walk produced.
//!
//! Rule identities are computed once with `fs::metadata` on the fixed rule
//! roots. Those roots are root-owned trusted locations, so following their
//! links at build time is safe; this is the only path-based lookup in the
//! restore code, and the two functions that do it carry the only exemption
//! from the path-call check (P002 batch 1e design 13.9).
#![deny(clippy::disallowed_methods)]

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use prx_sd_safefs::fsat::FileId;

/// One rule: a location and whether it is denied or an exception.
#[derive(Debug)]
struct Rule {
    components: Vec<String>,
    deny: bool,
    identity: Option<FileId>,
}

#[derive(Debug)]
pub struct DenyList {
    rules: Vec<Rule>,
}

/// Locations a restore must never write into, as `(path, deny)`; `deny ==
/// false` marks an exception inside a denied location.
fn rule_paths() -> Vec<(PathBuf, bool)> {
    const DENY: &[&str] = &[
        // System binaries, libraries and configuration (all Unix).
        "/etc",
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib32",
        "/lib64",
        "/libx32",
        "/boot",
        // Kernel and device interfaces.
        "/proc",
        "/sys",
        "/dev",
        // Service manager runtime state and cron persistence (Linux).
        "/run/systemd",
        "/var/spool/cron",
        // Root's home: shell start-up files, SSH keys and user units all run
        // as root (`/var/root` is macOS's, canonically `/private/var/root`).
        "/root",
        "/var/root",
        "/private/var/root",
        // macOS: `/etc`, `/var` and `/tmp` are links into `/private`, and a
        // physical path carries the `/private` form.
        "/System",
        "/Library",
        "/private/etc",
        "/private/var",
    ];
    // Per-user and shared temporary directories under `/private/var` stay
    // usable (`$TMPDIR` is `/var/folders/...`).
    const ALLOW: &[&str] = &["/private/var/folders", "/private/var/tmp"];

    DENY.iter()
        .map(|p| (PathBuf::from(p), true))
        .chain(ALLOW.iter().map(|p| (PathBuf::from(p), false)))
        .collect()
}

/// Whether path components are compared ignoring ASCII case.
const CASE_INSENSITIVE: bool = cfg!(any(target_os = "macos", target_os = "ios"));

/// Normalised components for comparison: root and `.` dropped, ASCII case
/// folded where the platform ignores case.
fn normalise(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|c| {
            let s = match c {
                Component::Normal(n) => n.to_string_lossy().into_owned(),
                Component::Prefix(p) => p.as_os_str().to_string_lossy().into_owned(),
                Component::RootDir | Component::CurDir | Component::ParentDir => return None,
            };
            Some(if CASE_INSENSITIVE { s.to_ascii_lowercase() } else { s })
        })
        .collect()
}

#[allow(clippy::disallowed_methods)] // fixed root-owned rule roots, design 2.4 step 3
fn identity(path: &Path) -> Option<FileId> {
    fs::metadata(path).ok().map(|m| FileId::of(&m))
}

impl DenyList {
    #[allow(clippy::disallowed_methods)] // fixed root-owned rule roots, design 2.4 step 3
    fn build() -> Self {
        let mut rules = Vec::new();
        for (path, deny) in rule_paths() {
            let mut forms = vec![normalise(&path)];
            if let Ok(canonical) = path.canonicalize() {
                let c = normalise(&canonical);
                if !forms.contains(&c) {
                    forms.push(c);
                }
            }
            let id = identity(&path);
            for components in forms {
                rules.push(Rule {
                    components,
                    deny,
                    identity: id,
                });
            }
        }
        Self { rules }
    }

    /// A list of the given rules only, each matched by the name as given and
    /// by the identity of what it resolves to now. For tests.
    #[cfg(test)]
    pub fn from_rules(rules: &[(&Path, bool)]) -> Self {
        Self {
            rules: rules
                .iter()
                .map(|(path, deny)| Rule {
                    components: normalise(path),
                    deny: *deny,
                    identity: identity(path),
                })
                .collect(),
        }
    }

    /// Longest matching rule by path components decides.
    pub fn denies_by_name(&self, path: &Path) -> bool {
        let target = normalise(path);
        self.rules
            .iter()
            .filter(|r| target.starts_with(&r.components))
            .max_by_key(|r| r.components.len())
            .is_some_and(|r| r.deny)
    }

    /// `chain` lists the identities of the directories a walk opened, from
    /// `/` down. The deepest one that is a rule location decides.
    pub fn denies_by_identity(&self, chain: impl IntoIterator<Item = FileId>) -> bool {
        let mut verdict = false;
        for id in chain {
            if let Some(rule) = self.rules.iter().find(|r| r.identity == Some(id)) {
                verdict = rule.deny;
            }
        }
        verdict
    }

    /// Whether `id` is the identity of a rule that denies (never of an
    /// exception). Used for a directory found at a missing name during a
    /// restore (design 13.4 check 2): phase 1 already allowed the chain
    /// above it, so only a deny rule at that directory can change the
    /// verdict.
    pub fn denies_identity(&self, id: FileId) -> bool {
        self.rules.iter().any(|r| r.deny && r.identity == Some(id))
    }
}

/// The built-in deny list, built on first use.
pub fn deny_list() -> &'static DenyList {
    static LIST: OnceLock<DenyList> = OnceLock::new();
    LIST.get_or_init(DenyList::build)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_deny_list_compares_path_components() {
        let list = deny_list();
        assert!(list.denies_by_name(Path::new("/etc")));
        assert!(list.denies_by_name(Path::new("/etc/x")));
        assert!(!list.denies_by_name(Path::new("/etcetera/x")));
        assert!(!list.denies_by_name(Path::new("/home/etc/x")));
        assert!(list.denies_by_name(Path::new("/root/.ssh/authorized_keys")));
        assert!(list.denies_by_name(Path::new("/root/notes.txt")));
        assert!(list.denies_by_name(Path::new("/root/.bashrc")));
        assert!(list.denies_by_name(Path::new("/root")));
        assert!(!list.denies_by_name(Path::new("/rootfs/x")));
        assert!(!list.denies_by_name(Path::new("/home/root/x")));
        assert!(list.denies_by_name(Path::new("/var/root/.profile")));
        assert!(list.denies_by_name(Path::new("/run/systemd/system/x.service")));
        assert!(!list.denies_by_name(Path::new("/run/user/1000/x")));
    }

    #[test]
    fn restore_deny_list_covers_macos_canonical_locations() {
        let list = deny_list();
        assert!(list.denies_by_name(Path::new("/private/etc/passwd")));
        assert!(list.denies_by_name(Path::new("/private/var/root/.ssh/authorized_keys")));
        assert!(list.denies_by_name(Path::new("/private/var/db/x")));
        assert!(list.denies_by_name(Path::new("/System/Library/x")));
        assert!(list.denies_by_name(Path::new("/Library/LaunchDaemons/x.plist")));
        assert!(!list.denies_by_name(Path::new("/private/var/folders/ab/cd/T/x")));
        assert!(!list.denies_by_name(Path::new("/private/var/tmp/x")));
        assert!(!list.denies_by_name(Path::new("/private/tmp/x")));
        assert!(!list.denies_by_name(Path::new("/Users/me/Library/x")));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn restore_deny_list_ignores_ascii_case_on_macos() {
        let list = deny_list();
        assert!(list.denies_by_name(Path::new("/LIBRARY/x")));
        assert!(list.denies_by_name(Path::new("/private/ETC/x")));
    }

    #[test]
    fn restore_deny_list_matches_by_identity() {
        // `/etc` exists on every Unix; its identity is in the list whatever
        // name reaches it. The deepest rule decides: an exception below a
        // denied location allows, a denied location below it denies again.
        let list = deny_list();
        let root = identity(Path::new("/")).unwrap();
        let etc = identity(Path::new("/etc")).unwrap();
        assert!(list.denies_by_identity([root, etc]));
        assert!(!list.denies_by_identity([root]));

        let tmp = tempfile::tempdir().unwrap();
        let denied = tmp.path().join("denied");
        let allowed = denied.join("allowed");
        let again = allowed.join("again");
        fs::create_dir_all(&again).unwrap();
        let list = DenyList::from_rules(&[(&denied, true), (&allowed, false), (&again, true)]);
        let [d, a, g] = [&denied, &allowed, &again].map(|p| identity(p).unwrap());
        assert!(list.denies_by_identity([root, d]));
        assert!(!list.denies_by_identity([root, d, a]));
        assert!(list.denies_by_identity([root, d, a, g]));
        // A single identity: deny rules only, never an exception.
        assert!(list.denies_identity(d));
        assert!(!list.denies_identity(a));
        assert!(list.denies_identity(g));
        assert!(!list.denies_identity(root));
    }
}
