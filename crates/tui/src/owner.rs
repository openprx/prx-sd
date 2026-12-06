//! Who owns the data directory, and what follows from it for a front end
//! that may run as root (batch 3b, from the batch 3a audit):
//!
//! - the interim root guard of unit 1e-5: as root, a data directory whose
//!   nearest existing ancestor root does not own is not set up
//!   ([`root_guard_owner`]);
//! - the poll gate: `Sdk::dashboard` and `Sdk::engine_info` read the data
//!   directory without the guarded reads of batch 1e-4 (and open the LMDB
//!   environment, which writes), so they are not called on a data directory
//!   the effective user does not own, nor with `--read-only` ([`poll_gate`]);
//! - which command a permission hint may suggest ([`HintContext`]): `sudo`
//!   only for the hosts file, and `sudo sd tui --data-dir <dir>` only when
//!   the data directory belongs to root.
//!
//! Every check is an `lstat`; nothing here opens, follows or writes.

use std::path::Path;

use crate::sanitize::SafeText;

/// The owner uid of `path`, or of its nearest existing ancestor; `None`
/// when no ancestor can be examined (or off Unix).
pub fn nearest_owner(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        path.ancestors()
            .find_map(|p| std::fs::symlink_metadata(p).ok())
            .map(|m| m.uid())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// The owner uid of `path` itself, from one `lstat` (a link is not
/// followed); `None` when it cannot be examined (or off Unix).
pub fn path_owner(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(path).ok().map(|m| m.uid())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// The effective uid; `None` off Unix.
#[cfg_attr(unix, expect(clippy::unnecessary_wraps, reason = "None off Unix"))]
pub fn effective_uid() -> Option<u32> {
    #[cfg(unix)]
    {
        Some(nix::unistd::geteuid().as_raw())
    }
    #[cfg(not(unix))]
    {
        None
    }
}

/// The decision of the root guard: as root (`euid` 0), a data directory
/// whose nearest existing ancestor is owned by another uid is not set up;
/// the result is that owner's uid.
pub const fn root_guard(euid: Option<u32>, owner: Option<u32>) -> Option<u32> {
    match (euid, owner) {
        (Some(0), Some(owner)) if owner != 0 => Some(owner),
        _ => None,
    }
}

/// [`root_guard`] for the running process and `data_dir`; for the CLI,
/// which skips its first-run set-up when this returns a uid.
pub fn root_guard_owner(data_dir: &Path) -> Option<u32> {
    root_guard(effective_uid(), nearest_owner(data_dir))
}

/// Why the Status screen does not call `Sdk::dashboard`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// `--read-only`: the dashboard path can still write the database
    /// until batch 1e-4.
    ReadOnly,
    /// The data directory belongs to another uid.
    ForeignOwner { owner: u32 },
    /// The owner could not be determined while running as root.
    OwnerUnknown,
}

/// The poll gate (plan, batch 3a audit round 3, binding for 3b and every
/// later front end until 1e-4 is merged).
pub const fn poll_gate(read_only: bool, euid: Option<u32>, owner: Option<u32>) -> Option<Gate> {
    if read_only {
        return Some(Gate::ReadOnly);
    }
    match (euid, owner) {
        (Some(euid), Some(owner)) if euid != owner => Some(Gate::ForeignOwner { owner }),
        (Some(0), None) => Some(Gate::OwnerUnknown),
        _ => None,
    }
}

/// What a permission hint may suggest for the data directory.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HintContext {
    /// The data directory, for `sudo sd tui --data-dir <dir>`.
    pub(crate) data_dir: SafeText,
    /// Owner uid of the data directory (or its nearest existing ancestor).
    pub(crate) owner: Option<u32>,
}

/// `sudo sd tui --data-dir <dir>`: offered only when root owns the data
/// directory (batch 3b `sudo` rule).
pub fn sudo_tui_command(data_dir: &SafeText) -> SafeText {
    let mut command = SafeText::new(&format!(
        "{} {} ",
        crate::cli_commands::SUDO_TUI,
        crate::cli_commands::DATA_DIR_FLAG
    ));
    command.append(data_dir);
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_guard_skips_set_up_only_as_root_on_a_foreign_directory() {
        assert_eq!(root_guard(Some(0), Some(1000)), Some(1000));
        assert_eq!(root_guard(Some(0), Some(0)), None);
        assert_eq!(root_guard(Some(1000), Some(1001)), None);
        assert_eq!(root_guard(Some(0), None), None);
        assert_eq!(root_guard(None, Some(5)), None);
    }

    #[test]
    fn nearest_owner_walks_up_to_an_existing_ancestor() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("a/b/c");
        if cfg!(unix) {
            assert_eq!(nearest_owner(&missing), nearest_owner(dir.path()));
            assert_eq!(nearest_owner(dir.path()), effective_uid());
        }
    }

    #[test]
    fn poll_gate_cases() {
        assert_eq!(poll_gate(true, Some(1000), Some(1000)), Some(Gate::ReadOnly));
        assert_eq!(poll_gate(false, Some(1000), Some(1000)), None);
        assert_eq!(poll_gate(false, Some(0), Some(0)), None);
        assert_eq!(
            poll_gate(false, Some(0), Some(1000)),
            Some(Gate::ForeignOwner { owner: 1000 })
        );
        assert_eq!(poll_gate(false, Some(0), None), Some(Gate::OwnerUnknown));
        assert_eq!(poll_gate(false, None, None), None);
    }
}
