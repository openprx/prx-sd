//! Start-up check of the scan's working directories (design 9.4, Amendment
//! H1-A3, A3.3).
//!
//! `/work`, `/data`, `/out` and `$TMPDIR` are tmpfs mounts owned by the run
//! user. `prx-bench-scan` decrypts and expands into them, and `clamscan`
//! extracts archive members into `$TMPDIR`; a directory the run user cannot
//! write would make the scan fail late or, for `clamscan`, count archives as
//! unparsed. The scan therefore aborts with `workdir_not_writable=<dest>`
//! before it reads any sample unless each directory lies on a mount that is
//! mounted `rw` and that the self-check found writable.

use std::path::{Path, PathBuf};

use detection_bench_selfcheck::Mount;

/// The mount whose mount point is the longest prefix (by path component) of
/// `dest`.
fn covering<'a>(mounts: &'a [Mount], dest: &Path) -> Option<&'a Mount> {
    mounts
        .iter()
        .filter(|m| dest.starts_with(Path::new(&m.mount_point)))
        .max_by_key(|m| Path::new(&m.mount_point).components().count())
}

/// The first of `dests` that does not lie on a writable `rw` mount, where
/// `writable` lists the mount points the self-check could create a file in.
pub fn first_not_writable<'a>(mounts: &[Mount], writable: &[String], dests: &[&'a Path]) -> Option<&'a Path> {
    dests.iter().copied().find(|d| {
        !d.is_absolute()
            || covering(mounts, d)
                .is_none_or(|m| !m.options.iter().any(|o| o == "rw") || !writable.iter().any(|w| w == &m.mount_point))
    })
}

/// `$TMPDIR`, or `/tmp` when it is unset or empty.
pub fn tmpdir() -> PathBuf {
    std::env::var_os("TMPDIR")
        .filter(|v| !v.is_empty())
        .map_or_else(|| PathBuf::from("/tmp"), PathBuf::from)
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn mount(point: &str, opts: &str) -> Mount {
        Mount {
            mount_point: point.to_owned(),
            options: opts.split(',').map(str::to_owned).collect(),
        }
    }

    /// The mount table of the scan shape: read-only root, four tmpfs mounts.
    fn table() -> Vec<Mount> {
        vec![
            mount("/", "ro,nosuid,nodev"),
            mount("/work", "rw,nosuid,nodev,noexec"),
            mount("/data", "rw,nosuid,nodev,noexec"),
            mount("/out", "rw,nosuid,nodev,noexec"),
            mount("/tmp", "rw,nosuid,nodev,noexec"),
            mount("/results", "rw,nosuid,nodev,noexec"),
        ]
    }

    fn all_writable() -> Vec<String> {
        ["/work", "/data", "/out", "/tmp", "/results"]
            .map(str::to_owned)
            .to_vec()
    }

    fn dests() -> [&'static Path; 4] {
        [
            Path::new("/work"),
            Path::new("/data"),
            Path::new("/out"),
            Path::new("/tmp"),
        ]
    }

    #[test]
    fn passes_when_every_workdir_is_a_writable_mount() {
        assert_eq!(first_not_writable(&table(), &all_writable(), &dests()), None);
        // A directory below a writable mount counts as that mount.
        assert_eq!(
            first_not_writable(&table(), &all_writable(), &[Path::new("/work/run-1/x")]),
            None
        );
    }

    #[test]
    fn names_the_first_workdir_the_run_user_cannot_write() {
        // The A3.3 defect: a root-owned tmpfs is rw, but not writable by the run user.
        for (i, d) in ["/work", "/data", "/out", "/tmp"].iter().enumerate() {
            let w: Vec<String> = all_writable().into_iter().filter(|w| w != d).collect();
            assert_eq!(first_not_writable(&table(), &w, &dests()), Some(dests()[i]), "{d}");
        }
    }

    #[test]
    fn refuses_read_only_missing_and_relative_workdirs() {
        // Mounted read-only: not writable, whatever the probe says.
        let mut t = table();
        t[2] = mount("/data", "ro,nosuid,nodev,noexec");
        assert_eq!(
            first_not_writable(&t, &all_writable(), &dests()),
            Some(Path::new("/data"))
        );
        // No mount of its own: it falls on the read-only root.
        let t: Vec<Mount> = table().into_iter().filter(|m| m.mount_point != "/out").collect();
        assert_eq!(
            first_not_writable(&t, &all_writable(), &dests()),
            Some(Path::new("/out"))
        );
        // A name that only shares a prefix is not covered by that mount.
        assert_eq!(
            first_not_writable(&table(), &all_writable(), &[Path::new("/workspace")]),
            Some(Path::new("/workspace"))
        );
        // A relative TMPDIR is refused.
        assert_eq!(
            first_not_writable(&table(), &all_writable(), &[Path::new("tmp")]),
            Some(Path::new("tmp"))
        );
        // An empty mount table refuses everything.
        assert_eq!(first_not_writable(&[], &[], &dests()), Some(Path::new("/work")));
    }
}
