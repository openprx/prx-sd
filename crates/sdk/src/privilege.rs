//! Process privilege and what the current user may do.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::{Sdk, blocking};

/// Privilege of the current process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Privilege {
    /// Effective user is root.
    Root,
    /// Effective user is not root.
    User { uid: u32 },
    /// Not determined on this platform (Windows in this version).
    Unknown,
}

/// What the current process can do, probed without writing anything.
///
/// The probes can be wrong (ACLs, read-only mounts, races); an action still
/// reports [`crate::SdkError::PermissionDenied`] if it fails.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Capabilities {
    pub privilege: Privilege,
    pub data_dir_writable: bool,
    pub quarantine_readable: bool,
    pub hosts_file_writable: bool,
}

#[cfg(unix)]
pub fn current() -> Privilege {
    let euid = nix::unistd::geteuid();
    if euid.is_root() {
        Privilege::Root
    } else {
        Privilege::User { uid: euid.as_raw() }
    }
}

#[cfg(not(unix))]
pub const fn current() -> Privilege {
    Privilege::Unknown
}

/// Path of the system hosts file (same as `prx_sd_realtime::DnsFilter`).
pub fn hosts_file() -> &'static Path {
    #[cfg(windows)]
    {
        Path::new(r"C:\Windows\System32\drivers\etc\hosts")
    }
    #[cfg(not(windows))]
    {
        Path::new("/etc/hosts")
    }
}

#[cfg(unix)]
pub fn can_write(path: &Path) -> bool {
    nix::unistd::access(path, nix::unistd::AccessFlags::W_OK).is_ok()
}

#[cfg(unix)]
pub fn can_read_dir(path: &Path) -> bool {
    use nix::unistd::AccessFlags;
    nix::unistd::access(path, AccessFlags::R_OK | AccessFlags::X_OK).is_ok()
}

#[cfg(unix)]
pub fn can_read(path: &Path) -> bool {
    nix::unistd::access(path, nix::unistd::AccessFlags::R_OK).is_ok()
}

// Without `access(2)` the read-only attribute is the best probe std offers;
// ACLs are not considered.
#[cfg(not(unix))]
pub fn can_write(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| !m.permissions().readonly())
}

#[cfg(not(unix))]
pub fn can_read_dir(path: &Path) -> bool {
    std::fs::read_dir(path).is_ok()
}

#[cfg(not(unix))]
pub fn can_read(path: &Path) -> bool {
    std::fs::File::open(path).is_ok()
}

/// Whether the hosts file can be replaced: the file and its directory are
/// writable (a change is written to a temporary file that is renamed).
fn hosts_writable(path: &Path) -> bool {
    can_write(path) && path.parent().is_some_and(can_write)
}

/// Whether the read-only quarantine calls can read the vault. A vault that
/// does not exist yet counts as readable (the calls return empty results).
fn quarantine_readable(dir: &Path) -> bool {
    if std::fs::symlink_metadata(dir).is_err() {
        return true;
    }
    let key = dir.join(".key");
    let meta = dir.join("meta");
    can_read_dir(dir)
        && (std::fs::symlink_metadata(&key).is_err() || can_read(&key))
        && (std::fs::symlink_metadata(&meta).is_err() || can_read_dir(&meta))
}

impl Sdk {
    /// What the current process can do, without writing anything.
    pub async fn capabilities(&self) -> Capabilities {
        let paths = self.inner.paths.clone();
        let hosts = self.inner.hosts_file.clone();
        let privilege = self.privilege();
        let probe = blocking(move || {
            Ok(Capabilities {
                privilege,
                data_dir_writable: can_write(paths.data_dir.as_path()),
                quarantine_readable: quarantine_readable(paths.quarantine.as_path()),
                hosts_file_writable: hosts_writable(&hosts),
            })
        })
        .await;
        probe.unwrap_or(Capabilities {
            privilege,
            data_dir_writable: false,
            quarantine_readable: false,
            hosts_file_writable: false,
        })
    }
}
