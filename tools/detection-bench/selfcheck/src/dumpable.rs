//! Non-dumpable harness processes (H1-c security audit MF3).
//!
//! `prx-bench-scan` runs `sd` and `clamscan` as children with its own UID. A child compromised by a sample
//! could otherwise open `/proc/<harness pid>/fd/1` and write raw bytes to the container's stdout, past the
//! harness's own status lines. With `PR_SET_DUMPABLE` at 0, `/proc/<pid>/fd` of the harness process is owned
//! by root and `ptrace_may_access` requires `CAP_SYS_PTRACE`, which no harness container holds, so no process
//! of the same UID can open it. The flag also keeps the process out of core dumps.
//!
//! Every harness binary calls [`set_not_dumpable`] first thing in `main`; the scanner's child runner refuses to
//! spawn unless [`is_not_dumpable`] holds. Off Linux (the macOS build of `prx-bench-tool` for `host-import`)
//! there is no such flag and no child, and both functions report success.

/// Sets `PR_SET_DUMPABLE` to 0 for the whole process.
#[cfg(target_os = "linux")]
pub fn set_not_dumpable() -> std::io::Result<()> {
    use rustix::process::{DumpableBehavior, set_dumpable_behavior};
    set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(std::io::Error::from)
}

/// True when the process is not dumpable (`PR_GET_DUMPABLE` returns 0).
#[cfg(target_os = "linux")]
pub fn is_not_dumpable() -> bool {
    use rustix::process::{DumpableBehavior, dumpable_behavior};
    matches!(dumpable_behavior(), Ok(DumpableBehavior::NotDumpable))
}

/// No dumpable flag off Linux.
#[cfg(not(target_os = "linux"))]
#[allow(clippy::missing_const_for_fn, clippy::unnecessary_wraps)]
pub fn set_not_dumpable() -> std::io::Result<()> {
    Ok(())
}

/// No dumpable flag off Linux.
#[cfg(not(target_os = "linux"))]
#[allow(clippy::missing_const_for_fn)]
pub fn is_not_dumpable() -> bool {
    true
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn set_not_dumpable_clears_the_flag_and_hides_proc_fd_from_the_same_uid() {
        set_not_dumpable().unwrap();
        assert!(is_not_dumpable());
        // `/proc/self/fd` of a non-dumpable process belongs to root (a same-UID child sees it that way).
        let st = rustix::fs::stat("/proc/self/fd").unwrap();
        assert_eq!(st.st_uid, 0);
    }
}
