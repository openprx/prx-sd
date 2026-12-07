//! The VM-side walks of `sweep` and `leak-scan` (design 15.4, 17.3, R3-M2,
//! audit R4-F5).
//!
//! The walk uses `lstat` and never follows a symbolic link. Only regular
//! files are opened, with `O_RDONLY|O_NOFOLLOW|O_NONBLOCK`. FIFOs, sockets,
//! device nodes and overlay whiteouts (character devices 0/0) are counted
//! as `special`, never opened, and do not fail the run: they hold no sample
//! bytes. Symbolic links are counted as `links`.
//!
//! No false zeros: `unreadable` counts every file or directory whose `open`,
//! `readdir` or `read` failed for any reason. A location fails if its
//! `unreadable` is not 0, its root does not exist, or its `files` is 0 where
//! content is implied.
//!
//! Inside the `vm-scan` container (design 3.4, `ops/bench/run-step.sh`) the
//! VM paths are bind-mounted read-only under `/host<path>` and the `prx-*`
//! volumes under `/vols/<name>`; [`vm_locations`] builds the fixed list from
//! that layout.

use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// One location to walk.
#[derive(Debug, Clone)]
pub struct Location {
    pub name: String,
    pub root: PathBuf,
    /// The location must hold at least one regular file.
    pub content_implied: bool,
    /// Paths relative to `root` that are not walked.
    pub exclude: Vec<PathBuf>,
}

/// Per-location counts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stats {
    pub files: u64,
    pub hits: u64,
    pub unreadable: u64,
    pub special: u64,
    pub links: u64,
    pub missing_root: bool,
}

impl Stats {
    /// True if the location passes the no-false-zero rule.
    pub const fn passes(&self, content_implied: bool) -> bool {
        !self.missing_root && self.unreadable == 0 && !(content_implied && self.files == 0)
    }
}

/// Opens a regular file without following links and without blocking.
#[cfg(unix)]
fn open_regular(path: &Path) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags};
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    Ok(File::from(fd))
}

#[cfg(not(unix))]
fn open_regular(path: &Path) -> io::Result<File> {
    File::open(path)
}

/// Walks `loc`, calling `visit` for every regular file. `visit` returns
/// whether the file is a hit; an error from it counts as unreadable.
pub fn walk(loc: &Location, visit: &mut dyn FnMut(&mut File) -> io::Result<bool>) -> Stats {
    let mut st = Stats::default();
    match std::fs::symlink_metadata(&loc.root) {
        Ok(m) if m.is_dir() => {}
        _ => {
            st.missing_root = true;
            return st;
        }
    }
    let excluded: Vec<PathBuf> = loc.exclude.iter().map(|e| loc.root.join(e)).collect();
    let mut stack = vec![loc.root.clone()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            st.unreadable += 1;
            continue;
        };
        for entry in entries {
            let Ok(entry) = entry else {
                st.unreadable += 1;
                continue;
            };
            let path = entry.path();
            if excluded.iter().any(|e| e == &path) {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                st.unreadable += 1;
                continue;
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                st.links += 1;
            } else if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file() {
                match open_regular(&path) {
                    Ok(mut f) => {
                        st.files += 1;
                        match visit(&mut f) {
                            Ok(true) => st.hits += 1,
                            Ok(false) => {}
                            Err(_) => st.unreadable += 1,
                        }
                    }
                    Err(_) => st.unreadable += 1,
                }
            } else {
                st.special += 1;
            }
        }
    }
    st
}

/// The fixed `vm-scan` location list (design 3.4, 15.4 item 4, 17.3).
///
/// `journal` names the journal directory the guest uses (`persistent`:
/// `/var/log/journal`; `volatile`: `/run/log/journal`); that one must hold
/// files. Both are walked.
pub fn vm_locations(base: &Path, persistent_journal: bool) -> io::Result<Vec<Location>> {
    let host = base.join("host");
    let enc = PathBuf::from("volumes/prx-corpus-enc");
    let mut out = vec![
        Location {
            name: "journal-var".into(),
            root: host.join("var/log/journal"),
            content_implied: persistent_journal,
            exclude: vec![],
        },
        Location {
            name: "journal-run".into(),
            root: host.join("run/log/journal"),
            content_implied: !persistent_journal,
            exclude: vec![],
        },
        Location {
            name: "storage-root".into(),
            root: host.join("var/lib/containers/storage"),
            content_implied: true,
            exclude: vec![enc.clone()],
        },
        Location {
            name: "coredump".into(),
            root: host.join("var/lib/systemd/coredump"),
            content_implied: false,
            exclude: vec![],
        },
        Location {
            name: "var-tmp".into(),
            root: host.join("var/tmp"),
            content_implied: false,
            exclude: vec![],
        },
        Location {
            name: "tmp".into(),
            root: host.join("tmp"),
            content_implied: false,
            exclude: vec![],
        },
    ];
    // The harness user's rootless storage: exactly one under /host/home.
    let mut rootless = Vec::new();
    if let Ok(homes) = std::fs::read_dir(host.join("home")) {
        for h in homes.flatten() {
            let p = h.path().join(".local/share/containers/storage");
            if std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_dir()) {
                rootless.push(p);
            }
        }
    }
    rootless.sort();
    out.push(Location {
        name: "storage-rootless".into(),
        // A missing or ambiguous rootless storage fails as a missing root.
        root: if rootless.len() == 1 {
            rootless.remove(0)
        } else {
            host.join("home/.missing")
        },
        content_implied: true,
        exclude: vec![enc],
    });
    // run-step mounts the prx-* volumes of the store the container runs in at /vols. The vm-scan container
    // runs rootful, while the harness volumes live in the run user's rootless store, which is already read
    // under storage-rootless; with no such volume podman creates no /vols, and that is not an error.
    let mut vols: Vec<PathBuf> = match std::fs::read_dir(base.join("vols")) {
        Ok(rd) => rd.flatten().map(|e| e.path()).collect(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e),
    };
    vols.sort();
    for v in vols {
        let name = v.file_name().and_then(|n| n.to_str()).unwrap_or("invalid").to_owned();
        if name == "prx-corpus-enc" || !name.starts_with("prx-") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "volume not allowed in vm-scan",
            ));
        }
        out.push(Location {
            name: format!("vol:{name}"),
            root: v,
            content_implied: false,
            exclude: vec![],
        });
    }
    Ok(out)
}

/// Reads a file in chunks into `f`.
pub fn for_each_chunk(file: &mut File, mut f: impl FnMut(&[u8])) -> io::Result<()> {
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        match file.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => f(buf.get(..n).unwrap_or_default()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}
