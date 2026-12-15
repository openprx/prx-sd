//! Listed commands held at exec (design 3.3, A2 and A3). The kernel stops a
//! governed process that execs a binary named by `command_patterns` before
//! its first instruction (`PT_STOP_CMDPAT`); the service reads the new argv
//! here and kills the process when it destroys snapshots or backups, or
//! mounts over a protected place, and resumes it otherwise.

use std::path::{Component, Path, PathBuf};

use prx_sd_trust::objsets::{CommandPattern, is_multi_call};

/// Places a governed mount helper may mount on or unmount, with whether the
/// place itself may be the target: none holds a protected file (an `AppImage`
/// mounts itself under `/tmp`, removable media under `/media` and `/run/media`).
const MOUNT_AREAS: [(&str, bool); 7] = [
    ("/tmp", false),
    ("/var/tmp", false),
    ("/dev/shm", false),
    ("/run/user", false),
    ("/media", true),
    ("/run/media", true),
    ("/mnt", true),
];

/// Options of the mount helpers whose value is the next argument.
const VALUE_OPTIONS: [&str; 13] = [
    "-t",
    "--types",
    "-o",
    "--options",
    "-O",
    "--test-opts",
    "-L",
    "--label",
    "-U",
    "--uuid",
    "-N",
    "--namespace",
    "--source",
];

/// Arguments longer than this never match a pattern word (no snapshot,
/// subcommand or option name is this long), which bounds the matching work
/// a governed process can cause.
const ARG_MAX: usize = 1024;

/// The rule a held command breaks: 2 (snapshot or backup destruction) or 3
/// (a mount helper aimed at a protected place); `None` resumes it. `exe` is
/// the executable, `argv` the new argument vector, `cwd` the process's
/// working directory (for relative mount targets).
pub fn rule(patterns: &[CommandPattern], exe: &Path, argv: &[String], cwd: Option<&Path>) -> Option<u32> {
    let base = |a: &str| a.rsplit('/').next().unwrap_or(a).to_owned();
    let mut exe_name = exe.file_name().and_then(|n| n.to_str()).map_or_default(base);
    let mut invoked = argv.first().map_or_default(|a| base(a));
    let mut rest = argv.get(1..).unwrap_or_default();
    if is_multi_call(&exe_name) {
        // The applet: the name of the link it was run through, else the
        // first argument (`busybox mount ...`).
        if invoked.is_empty() || is_multi_call(&invoked) {
            invoked = rest.first().map_or_default(|a| base(a));
            rest = rest.get(1..).unwrap_or_default();
        }
        exe_name.clone_from(&invoked);
    }
    for p in patterns {
        if p.binary != exe_name && p.binary != invoked {
            continue;
        }
        if p.target.as_deref() == Some("protected") {
            if mounts_all(rest) || mount_targets(rest, cwd).iter().any(|t| !in_mount_area(t)) {
                return Some(3);
            }
        } else if argv_matches(&p.argv, rest, p.binary == "btrfs") {
            return Some(2);
        }
    }
    None
}

/// The argument vector in `/proc/<pid>/cmdline`.
pub fn split_cmdline(raw: &[u8]) -> Vec<String> {
    raw.split(|b| *b == 0)
        .filter(|a| !a.is_empty())
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect()
}

/// Whether `args` match the pattern's argv: an option in the pattern
/// (`--delete*`) matches any argument; its words match consecutive
/// non-option arguments, starting at any of them (options with values
/// before a subcommand, as in `snapper -c root delete`). `abbrev` accepts
/// a non-empty prefix of a literal word (`btrfs su de`).
fn argv_matches(pat: &[String], args: &[String], abbrev: bool) -> bool {
    let (opts, words): (Vec<&String>, Vec<&String>) = pat.iter().partition(|p| p.starts_with('-'));
    if !opts.iter().all(|o| args.iter().any(|a| glob(o, a))) {
        return false;
    }
    if words.is_empty() {
        return true;
    }
    let plain = plain_args(args);
    (0..plain.len()).any(|start| {
        words
            .iter()
            .enumerate()
            .all(|(i, w)| plain.get(start + i).is_some_and(|a| word_matches(w, a, abbrev)))
    })
}

/// The non-option arguments; everything after `--` counts.
fn plain_args(args: &[String]) -> Vec<&String> {
    let mut out = Vec::new();
    let mut ended = false;
    for a in args {
        if !ended && a == "--" {
            ended = true;
        } else if ended || !a.starts_with('-') {
            out.push(a);
        }
    }
    out
}

fn word_matches(w: &str, a: &str, abbrev: bool) -> bool {
    glob(w, a) || (abbrev && !a.is_empty() && !w.contains(['*', '{']) && w.starts_with(a))
}

/// `*` and `{a,b}` globbing, as in the pattern files.
fn glob(p: &str, s: &str) -> bool {
    if s.len() > ARG_MAX {
        return false;
    }
    if let Some((head, rest)) = p.split_once('{')
        && let Some((alts, tail)) = rest.split_once('}')
    {
        return alts.split(',').any(|a| glob(&format!("{head}{a}{tail}"), s));
    }
    wild(p.as_bytes(), s.as_bytes())
}

/// `*` matching with one backtrack point: O(pattern × text).
fn wild(p: &[u8], s: &[u8]) -> bool {
    let (mut pi, mut si) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while si < s.len() {
        match p.get(pi) {
            Some(b'*') => {
                star = Some((pi, si));
                pi += 1;
            }
            Some(c) if Some(c) == s.get(si) => {
                pi += 1;
                si += 1;
            }
            _ => match star {
                Some((sp, ss)) => {
                    pi = sp + 1;
                    si = ss + 1;
                    star = Some((sp, ss + 1));
                }
                None => return false,
            },
        }
    }
    p.get(pi..).is_some_and(|r| r.iter().all(|c| *c == b'*'))
}

/// `mount -a`, `umount -a`: every entry at once.
fn mounts_all(args: &[String]) -> bool {
    args.iter().any(|a| a == "-a" || a == "--all")
}

/// The places a mount helper's arguments name: every absolute non-option
/// argument, a relative one that exists under `cwd`, and the value of
/// `--target`; devices (`/dev/...`) and CIFS shares (`//host/share`) are
/// sources and left out.
fn mount_targets(args: &[String], cwd: Option<&Path>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut it = args.iter();
    let mut ended = false;
    while let Some(a) = it.next() {
        if !ended && a == "--" {
            ended = true;
            continue;
        }
        let value = if !ended && a.starts_with('-') {
            if let Some(v) = a.strip_prefix("--target=") {
                v
            } else if a == "--target" {
                let Some(v) = it.next() else { break };
                v
            } else {
                if VALUE_OPTIONS.contains(&a.as_str()) {
                    it.next();
                }
                continue;
            }
        } else {
            a
        };
        if value.starts_with("//") {
            continue;
        }
        let path = if value.starts_with('/') {
            PathBuf::from(value)
        } else {
            match cwd.map(|c| c.join(value)) {
                Some(p) if std::fs::symlink_metadata(&p).is_ok() => p,
                _ => continue,
            }
        };
        if !path.starts_with("/dev") || path.starts_with("/dev/shm") {
            out.push(path);
        }
    }
    out
}

/// Whether a mount target lies in one of the [`MOUNT_AREAS`], after links
/// are resolved; a path that still holds `..` never does.
fn in_mount_area(target: &Path) -> bool {
    let real = std::fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    if real.components().any(|c| c == Component::ParentDir) {
        return false;
    }
    MOUNT_AREAS
        .iter()
        .any(|(area, itself)| real.starts_with(area) && (*itself || real != Path::new(area)))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use prx_sd_trust::objsets::ObjectSets;
    use prx_sd_trust::pattern::Homes;

    fn patterns() -> Vec<CommandPattern> {
        ObjectSets::compiled(&Homes { homes: Vec::new() })
            .command_patterns()
            .to_vec()
    }

    fn check(exe: &str, argv: &[&str]) -> Option<u32> {
        let argv: Vec<String> = argv.iter().map(|a| (*a).to_owned()).collect();
        rule(&patterns(), Path::new(exe), &argv, None)
    }

    #[test]
    fn snapshot_and_backup_destruction_is_refused() {
        assert_eq!(
            check("/usr/bin/btrfs", &["btrfs", "subvolume", "delete", "/.snapshots/1"]),
            Some(2)
        );
        assert_eq!(
            check("/usr/bin/btrfs", &["btrfs", "su", "de", "/.snapshots/1"]),
            Some(2)
        );
        assert_eq!(
            check("/usr/bin/btrfs", &["btrfs", "property", "set", "/s", "ro", "false"]),
            Some(2)
        );
        assert_eq!(
            check("/usr/sbin/zfs", &["zfs", "destroy", "-r", "pool/home@daily"]),
            Some(2)
        );
        assert_eq!(check("/usr/sbin/lvremove", &["lvremove", "-f", "vg/snap"]), Some(2));
        assert_eq!(check("/usr/bin/timeshift", &["timeshift", "--delete-all"]), Some(2));
        assert_eq!(
            check("/usr/bin/snapper", &["snapper", "-c", "root", "delete", "5"]),
            Some(2)
        );
        assert_eq!(
            check(
                "/usr/bin/restic",
                &["restic", "-r", "/srv/repo", "forget", "--keep-last", "1"]
            ),
            Some(2)
        );
        assert_eq!(check("/usr/bin/borg", &["borg", "prune", "::"]), Some(2));
    }

    #[test]
    fn multi_call_applets_are_read_from_the_argv() {
        assert_eq!(
            check(
                "/usr/bin/busybox",
                &["busybox", "mount", "--bind", "/tmp/a", "/home/u/.bashrc"]
            ),
            Some(3)
        );
        assert_eq!(
            check("/bin/busybox", &["mount", "--bind", "/tmp/a", "/home/u/.bashrc"]),
            Some(3),
            "run through a mount link"
        );
        assert_eq!(
            check("/usr/bin/toybox", &["toybox", "mount", "/dev/sdb1", "/media/usb"]),
            None
        );
        assert_eq!(check("/usr/bin/busybox", &["busybox", "ls", "/"]), None);
        assert_eq!(check("/usr/bin/busybox", &["busybox"]), None);
    }

    #[test]
    fn harmless_uses_of_the_same_tools_resume() {
        assert_eq!(
            check("/usr/bin/btrfs", &["btrfs", "subvolume", "list", "/mnt/delete"]),
            None
        );
        assert_eq!(check("/usr/bin/btrfs", &["btrfs", "filesystem", "df", "/"]), None);
        assert_eq!(check("/usr/sbin/zfs", &["zfs", "destroy", "pool/scratch"]), None);
        assert_eq!(check("/usr/sbin/zfs", &["zfs", "list", "-t", "snapshot"]), None);
        assert_eq!(check("/usr/bin/restic", &["restic", "backup", "/home"]), None);
        assert_eq!(check("/usr/bin/borg", &["borg", "create", "::x", "/home"]), None);
        assert_eq!(check("/usr/bin/ls", &["ls", "delete"]), None);
    }

    #[test]
    fn mount_helpers_may_use_temporary_and_media_places_only() {
        assert_eq!(
            check(
                "/usr/bin/fusermount",
                &["fusermount", "-o", "ro,nosuid", "--", "/tmp/.mount_AppX1"]
            ),
            None
        );
        assert_eq!(
            check("/usr/bin/fusermount", &["fusermount", "-u", "-z", "/tmp/.mount_AppX1"]),
            None
        );
        assert_eq!(check("/usr/bin/mount", &["mount", "/dev/sdb1", "/media/usb"]), None);
        assert_eq!(check("/usr/bin/mount", &["mount"]), None);
        assert_eq!(
            check("/usr/bin/mount", &["mount", "--bind", "/tmp/x", "/home/a/.bashrc"]),
            Some(3)
        );
        assert_eq!(
            check("/usr/bin/mount", &["mount", "-t", "tmpfs", "tmpfs", "/etc/cron.d"]),
            Some(3)
        );
        assert_eq!(check("/usr/bin/umount", &["umount", "-l", "/home"]), Some(3));
        assert_eq!(check("/usr/bin/umount", &["umount", "-a"]), Some(3));
        assert_eq!(
            check("/usr/bin/mount", &["mount", "--target", "/root", "/dev/sdb1"]),
            Some(3)
        );
        assert_eq!(
            check("/usr/bin/mount", &["mount", "/dev/sdb1", "/tmp/../home/a"]),
            Some(3)
        );
        assert_eq!(
            check("/usr/bin/mount", &["mount", "tmpfs", "/tmp"]),
            Some(3),
            "the whole of /tmp"
        );
        assert_eq!(
            check(
                "/usr/sbin/mount.cifs",
                &["mount.cifs", "//srv/share", "/mnt/share", "-o", "user=a"]
            ),
            None
        );
    }

    #[test]
    fn long_or_hostile_arguments_stay_cheap() {
        let long = "@".repeat(200_000);
        assert_eq!(check("/usr/sbin/zfs", &["zfs", "destroy", &long]), None);
        assert!(wild(b"*@*", b"pool@snap"));
        assert!(!wild(b"*@*", b"pool"));
        assert!(wild(b"--delete*", b"--delete"));
        assert!(glob("{delete,prune,compact}", "compact"));
        assert!(!glob("{delete,prune,compact}", "create"));
    }

    #[test]
    fn cmdline_is_split_on_nul() {
        assert_eq!(
            split_cmdline(b"btrfs\0subvolume\0delete\0/x\0"),
            ["btrfs", "subvolume", "delete", "/x"]
        );
    }
}
