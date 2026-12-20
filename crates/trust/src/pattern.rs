//! The object-set pattern language (design 1.6) and its deterministic
//! matcher.
//!
//! `~/` is the home of every account with a login shell plus `/root`;
//! `$XDG_RUNTIME_DIR` is `/run/user/*`; `**` is any depth, `*` any part of one
//! component, `{a,b}` alternatives, `!` an exclusion. No regular expressions.
//! Patterns are matched component by component; `**` is a state that may
//! consume any number of components, so matching is linear in the number of
//! components times the pattern length, with no backtracking blow-up.

use std::path::{Component, Path};

/// Most patterns one source pattern may expand to (brace alternatives times
/// homes); a pattern beyond it is refused.
pub const MAX_EXPANSION: usize = 4096;
/// Longest pattern accepted, in bytes.
pub const MAX_PATTERN_LEN: usize = 1024;

/// A pattern that cannot be compiled.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PatternError {
    #[error("pattern is empty or too long")]
    Length,
    #[error("pattern is not absolute (must start with `/`, `~/`, `$XDG_RUNTIME_DIR/` or `**/`)")]
    NotAbsolute,
    #[error("unbalanced or nested braces")]
    Braces,
    #[error("pattern expands to too many alternatives")]
    Expansion,
    #[error("`.` and `..` are not allowed in patterns")]
    DotComponent,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Comp {
    /// `**`: any number of components, including none.
    AnyDepth,
    /// One component; `*` matches any run of characters.
    Glob(String),
}

/// One component of a compiled pattern, as [`Pattern::components`] shows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatternComp<'a> {
    /// `**`.
    AnyDepth,
    /// One component; `*` matches any run of characters.
    Glob(&'a str),
}

/// One compiled pattern.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    comps: Vec<Comp>,
}

impl Pattern {
    /// Whether `path` (absolute) matches.
    pub fn matches(&self, path: &Path) -> bool {
        let mut parts = Vec::new();
        for c in path.components() {
            match c {
                Component::RootDir | Component::Prefix(_) | Component::CurDir => {}
                Component::ParentDir => return false,
                Component::Normal(s) => parts.push(s.to_string_lossy()),
            }
        }
        // `states[i]` is true when the first `i` pattern components have
        // matched the components read so far.
        let n = self.comps.len();
        let mut states = vec![false; n + 1];
        if let Some(first) = states.first_mut() {
            *first = true;
        }
        self.close(&mut states);
        for part in &parts {
            let mut next = vec![false; n + 1];
            for (i, comp) in self.comps.iter().enumerate() {
                if !states.get(i).copied().unwrap_or(false) {
                    continue;
                }
                match comp {
                    Comp::AnyDepth => set(&mut next, i),
                    Comp::Glob(g) => {
                        if glob_component(g, part) {
                            set(&mut next, i + 1);
                        }
                    }
                }
            }
            self.close(&mut next);
            if !next.iter().any(|s| *s) {
                return false;
            }
            states = next;
        }
        states.get(n).copied().unwrap_or(false)
    }

    /// Whether some path strictly below `path` can match: after `path`'s
    /// components, a state with components left is still live (F-B0L3-2:
    /// `path` holds a possible member).
    pub fn matches_strictly_below(&self, path: &Path) -> bool {
        let n = self.comps.len();
        self.run(path).is_some_and(|states| states.iter().take(n).any(|s| *s))
    }

    /// The live states after `path`; `None` when no state is live.
    fn run(&self, path: &Path) -> Option<Vec<bool>> {
        let n = self.comps.len();
        let mut states = vec![false; n + 1];
        if let Some(first) = states.first_mut() {
            *first = true;
        }
        self.close(&mut states);
        for c in path.components() {
            let part = match c {
                Component::RootDir | Component::Prefix(_) | Component::CurDir => continue,
                Component::ParentDir => return None,
                Component::Normal(s) => s.to_string_lossy(),
            };
            let mut next = vec![false; n + 1];
            for (i, comp) in self.comps.iter().enumerate() {
                if !states.get(i).copied().unwrap_or(false) {
                    continue;
                }
                match comp {
                    Comp::AnyDepth => set(&mut next, i),
                    Comp::Glob(g) => {
                        if glob_component(g, &part) {
                            set(&mut next, i + 1);
                        }
                    }
                }
            }
            self.close(&mut next);
            if !next.iter().any(|s| *s) {
                return None;
            }
            states = next;
        }
        Some(states)
    }

    /// Epsilon closure: a `**` may match no component.
    fn close(&self, states: &mut [bool]) {
        for (i, comp) in self.comps.iter().enumerate() {
            if *comp == Comp::AnyDepth && states.get(i).copied().unwrap_or(false) {
                set(states, i + 1);
            }
        }
    }

    /// The components, for the kernel compiler (B0-L3 `setmap`).
    pub fn components(&self) -> impl Iterator<Item = PatternComp<'_>> {
        self.comps.iter().map(|c| match c {
            Comp::AnyDepth => PatternComp::AnyDepth,
            Comp::Glob(g) => PatternComp::Glob(g.as_str()),
        })
    }

    /// The pattern as source text (`/a/**/b*`), after brace and home
    /// expansion.
    pub fn to_source(&self) -> String {
        let mut out = String::new();
        for c in &self.comps {
            out.push('/');
            match c {
                Comp::AnyDepth => out.push_str("**"),
                Comp::Glob(g) => out.push_str(g),
            }
        }
        if out.is_empty() {
            out.push('/');
        }
        out
    }

    /// The literal leading components before the first wildcard, as a path
    /// (the nearest existing ancestor a resolver starts from).
    pub fn literal_prefix(&self) -> std::path::PathBuf {
        let mut out = std::path::PathBuf::from("/");
        for comp in &self.comps {
            match comp {
                Comp::Glob(g) if !g.contains('*') => out.push(g),
                _ => break,
            }
        }
        out
    }
}

fn set(states: &mut [bool], i: usize) {
    if let Some(s) = states.get_mut(i) {
        *s = true;
    }
}

/// `*` glob over one component, linear-time two-pointer algorithm.
fn glob_component(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut mark = 0usize;
    while ti < t.len() {
        match p.get(pi) {
            Some('*') => {
                star = Some(pi);
                mark = ti;
                pi += 1;
            }
            Some(c) if Some(c) == t.get(ti) => {
                pi += 1;
                ti += 1;
            }
            _ => match star {
                Some(s) => {
                    pi = s + 1;
                    mark += 1;
                    ti = mark;
                }
                None => return false,
            },
        }
    }
    while p.get(pi) == Some(&'*') {
        pi += 1;
    }
    pi == p.len()
}

/// Expands `{a,b}` alternatives (not nested).
fn expand_braces(pattern: &str) -> Result<Vec<String>, PatternError> {
    let mut out = vec![String::new()];
    let mut rest = pattern;
    while let Some(open) = rest.find('{') {
        let (before, after) = rest.split_at(open);
        let after = after.get(1..).unwrap_or_default();
        let close = after.find('}').ok_or(PatternError::Braces)?;
        let (inner, tail) = after.split_at(close);
        if inner.contains('{') {
            return Err(PatternError::Braces);
        }
        let alternatives: Vec<&str> = inner.split(',').collect();
        let mut next = Vec::with_capacity(out.len().saturating_mul(alternatives.len()));
        for prefix in &out {
            for alt in &alternatives {
                next.push(format!("{prefix}{before}{alt}"));
            }
        }
        if next.len() > MAX_EXPANSION {
            return Err(PatternError::Expansion);
        }
        out = next;
        rest = tail.get(1..).unwrap_or_default();
    }
    if rest.contains('}') {
        return Err(PatternError::Braces);
    }
    for s in &mut out {
        s.push_str(rest);
    }
    Ok(out)
}

/// Where `~/` and `$XDG_RUNTIME_DIR` point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Homes {
    /// Home directories of accounts with a login shell, plus `/root`.
    pub homes: Vec<String>,
}

impl Homes {
    /// Homes read from the passwd database text: accounts whose shell is a
    /// login shell (excluding `nologin`, `false`, and utility shells such as
    /// `sync`/`halt`/`shutdown`) and whose home is not a system directory,
    /// plus `/root` (design 1.6, M8).
    pub fn from_passwd(passwd: &str) -> Self {
        const NON_LOGIN_SHELLS: [&str; 6] = ["nologin", "false", "sync", "halt", "shutdown", "poweroff"];
        const SYSTEM_DIRS: [&str; 13] = [
            "/bin",
            "/sbin",
            "/usr",
            "/usr/bin",
            "/usr/sbin",
            "/lib",
            "/lib64",
            "/etc",
            "/var",
            "/proc",
            "/sys",
            "/dev",
            "/nonexistent",
        ];
        let mut homes = vec!["/root".to_owned()];
        for line in passwd.lines() {
            let fields: Vec<&str> = line.split(':').collect();
            let (Some(home), Some(shell)) = (fields.get(5), fields.get(6)) else {
                continue;
            };
            let shell_name = shell.rsplit('/').next().unwrap_or_default();
            if shell.is_empty() || NON_LOGIN_SHELLS.contains(&shell_name) || !home.starts_with('/') {
                continue;
            }
            let home = home.trim_end_matches('/');
            if !home.is_empty() && !SYSTEM_DIRS.contains(&home) && !homes.iter().any(|h| h == home) {
                homes.push(home.to_owned());
            }
        }
        Self { homes }
    }

    /// Homes of this host: `/etc/passwd` plus every account the passwd
    /// database enumerates through NSS (LDAP, sssd, systemd-homed; design
    /// 1.6 "passwd database", audit S8), read with `getent passwd`; only
    /// `/root` when neither can be read.
    pub fn system() -> Self {
        let mut text = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
        if let Some(nss) = getent_passwd() {
            text.push('\n');
            text.push_str(&nss);
        }
        Self::from_passwd(&text)
    }
}

/// Where `getent` is looked for: absolute paths only, never `PATH`.
pub const GETENT_PATHS: [&str; 2] = ["/usr/bin/getent", "/bin/getent"];

/// `getent passwd` with a cleared environment, from a root-owned binary not
/// writable by group or other; `None` when unavailable or failing.
fn getent_passwd() -> Option<String> {
    let bin = GETENT_PATHS.iter().find(|p| root_owned_binary(Path::new(p)))?;
    let out = std::process::Command::new(bin)
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin:/bin")
        .arg("passwd")
        .stdin(std::process::Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(unix)]
fn root_owned_binary(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    crate::fsutil::open_regular(path).is_ok_and(|(_, m)| m.uid() == 0 && m.mode() & 0o022 == 0)
}

#[cfg(not(unix))]
const fn root_owned_binary(_path: &Path) -> bool {
    false
}

/// Compiles one source pattern (without a leading `!`) into the patterns it
/// stands for.
pub fn compile(source: &str, homes: &Homes) -> Result<Vec<Pattern>, PatternError> {
    if source.is_empty() || source.len() > MAX_PATTERN_LEN {
        return Err(PatternError::Length);
    }
    let mut out = Vec::new();
    for alt in expand_braces(source)? {
        let roots: Vec<String> = if let Some(rest) = alt.strip_prefix("~/") {
            homes.homes.iter().map(|h| format!("{h}/{rest}")).collect()
        } else if let Some(rest) = alt.strip_prefix("$XDG_RUNTIME_DIR/") {
            vec![format!("/run/user/*/{rest}")]
        } else if alt.starts_with('/') {
            vec![alt]
        } else if alt.starts_with("**/") {
            vec![format!("/{alt}")]
        } else {
            return Err(PatternError::NotAbsolute);
        };
        for root in roots {
            let mut comps = Vec::new();
            for part in root.split('/').filter(|p| !p.is_empty()) {
                if part == "." || part == ".." {
                    return Err(PatternError::DotComponent);
                }
                comps.push(if part == "**" {
                    Comp::AnyDepth
                } else {
                    Comp::Glob(part.to_owned())
                });
            }
            out.push(Pattern { comps });
            if out.len() > MAX_EXPANSION {
                return Err(PatternError::Expansion);
            }
        }
    }
    Ok(out)
}

/// A name pattern (`python*`) against a basename.
pub fn name_matches(pattern: &str, name: &str) -> bool {
    glob_component(pattern, name)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn homes() -> Homes {
        Homes::from_passwd(
            "root:x:0:0:root:/root:/bin/bash\n\
             daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n\
             alice:x:1000:1000::/home/alice:/bin/zsh\n\
             svc:x:999:999::/var/lib/svc:/bin/false\n",
        )
    }

    fn m(pattern: &str, path: &str) -> bool {
        compile(pattern, &homes())
            .unwrap()
            .iter()
            .any(|p| p.matches(Path::new(path)))
    }

    #[test]
    fn homes_are_login_accounts_and_root() {
        assert_eq!(homes().homes, vec!["/root".to_owned(), "/home/alice".to_owned()]);
    }

    #[test]
    fn globs_and_depth() {
        assert!(m("~/.ssh/id_*", "/home/alice/.ssh/id_ed25519"));
        assert!(m("~/.ssh/id_*", "/root/.ssh/id_rsa"));
        assert!(!m("~/.ssh/id_*", "/var/lib/svc/.ssh/id_rsa"));
        assert!(!m("~/.ssh/id_*", "/home/alice/.ssh/sub/id_rsa"));
        assert!(m("**/*.kdbx", "/srv/vault/passwords.kdbx"));
        assert!(m("**/*.kdbx", "/a.kdbx"));
        assert!(m("/etc/cron*/**", "/etc/cron.d/job"));
        assert!(m("/etc/cron*/**", "/etc/crontab/x"));
        assert!(m("/etc/systemd/**", "/etc/systemd"));
        assert!(m(
            "~/.mozilla/firefox/*/{logins.json,key4.db}",
            "/home/alice/.mozilla/firefox/ab.default/key4.db"
        ));
        assert!(m(
            "$XDG_RUNTIME_DIR/systemd/user/**",
            "/run/user/1000/systemd/user/x.service"
        ));
        assert!(m(
            "~/{.config,snap/*/common/.config}/{chromium,opera}/*/{Login Data,Cookies}",
            "/home/alice/snap/chromium/common/.config/chromium/Default/Login Data"
        ));
        assert!(!m("/etc/passwd", "/etc/passwd/../shadow"));
    }

    #[test]
    fn star_matching_is_linear_on_hostile_input() {
        let pattern = format!("/{}", "*a".repeat(30));
        let p = compile(&pattern, &homes()).unwrap();
        let name = format!("/{}b", "a".repeat(5000));
        let start = std::time::Instant::now();
        assert!(!p.iter().any(|p| p.matches(Path::new(&name))));
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        let deep = format!("/{}/x", "d/".repeat(2000));
        assert!(m("/**/**/**/x", &deep));
    }

    #[test]
    fn malformed_patterns_are_refused() {
        assert_eq!(compile("relative/x", &homes()), Err(PatternError::NotAbsolute));
        assert_eq!(compile("/a/{b", &homes()), Err(PatternError::Braces));
        assert_eq!(compile("/a/{b,{c}}", &homes()), Err(PatternError::Braces));
        assert_eq!(compile("/a/../b", &homes()), Err(PatternError::DotComponent));
        assert_eq!(compile("", &homes()), Err(PatternError::Length));
        let many = "/{a,b,c,d}".repeat(8);
        assert_eq!(compile(&many, &homes()), Err(PatternError::Expansion));
    }

    #[test]
    fn name_patterns() {
        assert!(name_matches("python*", "python3.12"));
        assert!(name_matches("lua*", "lua"));
        assert!(!name_matches("python*", "ipython"));
    }

    #[test]
    fn from_passwd_excludes_utility_accounts_and_system_dirs() {
        let passwd = "\
root:x:0:0:root:/root:/bin/bash
sync:x:4:65534:sync:/bin:/bin/sync
halt:x:7:0:halt:/sbin:/sbin/halt
shutdown:x:6:0:shutdown:/sbin:/sbin/shutdown
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
weird:x:99:99:weird:/usr/bin:/bin/sh
alice:x:1000:1000::/home/alice:/bin/bash
";
        let h = Homes::from_passwd(passwd);
        assert_eq!(h.homes, vec!["/root".to_owned(), "/home/alice".to_owned()]);
    }
}
