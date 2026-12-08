//! Children sd runs and believes (B0-L1 audit R2-M1).
//!
//! sd runs a few root-owned tools (rpm, rpmkeys) and trusts what they print.
//! A tool that the kernel governed during its run (a hijack, an untrusted
//! exec, an untrusted library) may print anything, so its output must be
//! discarded. The definitive answer comes from the kernel side (B0-L2): it
//! sees the child's whole life. [`ChildGovernance`] is the seam for that
//! query. It is wired at the integration step after B0-L1 and B0-L2 land
//! (Lead); until then the callers apply their own checks of the tool and
//! its environment before and after each run, and a caller given no
//! [`ChildGovernance`] relies on those checks alone.

use std::path::PathBuf;

/// One finished child run: the child's process id (its thread-group id,
/// as the kernel reports it) and the program it was started as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChildRun {
    pub pid: u32,
    pub program: PathBuf,
}

/// The kernel's answer to "did this child run ungoverned" (B0-L2).
pub trait ChildGovernance: Send + Sync + std::fmt::Debug {
    /// Whether the child stayed ungoverned from its exec to its exit: never
    /// placed in a governed tree, never hijacked, never executed or mapped
    /// an untrusted object. It is asked after the child has exited and been
    /// reaped, so the implementation keys its record by the exit it saw for
    /// that pid. `Ok(false)` and any error discard the child's output.
    fn ran_ungoverned(&self, child: &ChildRun) -> std::io::Result<bool>;
}
