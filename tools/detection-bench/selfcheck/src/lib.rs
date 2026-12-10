//! Mount, memfd, namespace and core-dump self-check (design P010-H 9.4, M2,
//! R3-F5, Amendment 3.1-M, Amendment H1-A2).
//!
//! Shared by `prx-bench-scan`, `prx-bench-tool` and `prx-bench-fetch`.
//!
//! At start-up the harness reads `/proc/self/mountinfo` and requires
//! `noexec` on every read-write mount it can create a file in. It requires
//! that `core_pattern` is `|/bin/false` and that `RLIMIT_CORE` is 0:0, the
//! exact memfd probe values of Amendment 3.1-M, M.5, the memfd mechanism
//! `seccomp`, and the exact namespace and mount probe values of H1-A2,
//! A2.2.5 ([`ns`]). The `default` and `vm-scan` profiles both run under
//! `prx-bench.json`, so the requirements are the same in both (A2.2.4).
//!
//! The evaluation is split from the probing. [`evaluate`] is a pure function
//! over [`Observed`]. The memfd probe sequence ([`probe_memfd`]) runs against
//! the [`MemfdSys`] seam and the namespace probes ([`ns::probe_ns`]) against
//! the [`ns::NsSys`] seam, so the unit tests drive all of it with synthetic
//! syscall results. The Linux implementations of the seams call the syscalls
//! directly and run only in the harness containers.
//!
//! The markers are a contract with the harness seccomp profile
//! `prx-bench.json` (design 3.4, M.4 item 2): `memfd_create` called with
//! exactly the flags [`SECCOMP_MARKER_FLAGS`] answers with errno
//! [`SECCOMP_MARKER_ERRNO`] (rule S3), and `acct` answers with errno
//! [`ACCT_MARKER_ERRNO`] (rule S4). Without the profile the kernel answers
//! `EINVAL` for the unknown flag bit and `EPERM` for `acct`.
//!
//! No probe runs code. The exec probes target an exec-sealed memfd holding
//! only [`EXEC_PROBE_BYTES`], a script line whose interpreter does not exist:
//! if the kernel ever granted the exec, the call would fail with `ENOENT`
//! before the process image is replaced.

pub mod dumpable;
pub mod ns;

pub use dumpable::{is_not_dumpable, set_not_dumpable};
pub use ns::{NsObserved, NsSys, probe_ns};

/// `memfd_create` flags of the seccomp marker call: exactly `0x4000_0000`.
///
/// Rule S3 of `prx-bench.json` (M.4 item 2) compares the flags argument for
/// equality with this value; `ops/bench/make-seccomp.sh` writes it into the
/// profile. The `MFD_NOEXEC_SEAL` bit is clear, so S3 never overlaps the
/// allow rule S2, and the unknown high bit makes the kernel refuse the call
/// with `EINVAL` when no profile intercepts it. No other flag is added.
pub const SECCOMP_MARKER_FLAGS: u32 = 0x4000_0000;
/// `ENOTRECOVERABLE`: the errno of the memfd marker rule S3.
pub const SECCOMP_MARKER_ERRNO: i32 = 131;
/// `EHWPOISON`: the errno of the `acct` marker rule S4.
pub const ACCT_MARKER_ERRNO: i32 = 133;
/// The only accepted `core_pattern`.
pub const EXPECTED_CORE_PATTERN: &str = "|/bin/false";

/// `MFD_CLOEXEC`.
pub const MFD_CLOEXEC: u32 = 0x0001;
/// `MFD_ALLOW_SEALING`.
pub const MFD_ALLOW_SEALING: u32 = 0x0002;
/// `MFD_NOEXEC_SEAL` (Linux 6.3 and later): no execute bits and `F_SEAL_EXEC`.
pub const MFD_NOEXEC_SEAL: u32 = 0x0008;
/// `MFD_EXEC` (Linux 6.3 and later).
pub const MFD_EXEC: u32 = 0x0010;
/// `F_SEAL_EXEC`, as reported by `fcntl(F_GET_SEALS)`.
pub const F_SEAL_EXEC: u32 = 0x0020;
/// The name every probe memfd is created with.
pub const MEMFD_NAME: &str = "prx-bench-selfcheck";
/// The mode the `fchmod` probe asks for.
pub const FCHMOD_PROBE_MODE: u32 = 0o700;
/// The bytes written into the sealed memfd before the exec probes: a script
/// line whose interpreter does not exist, so nothing can ever run.
pub const EXEC_PROBE_BYTES: &[u8] = b"#!/nonexistent/prx-bench-selfcheck\n";

/// One mount from `mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub mount_point: String,
    pub options: Vec<String>,
}

impl Mount {
    fn has(&self, opt: &str) -> bool {
        self.options.iter().any(|o| o == opt)
    }
}

/// Outcome of one probe syscall.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Call {
    /// The call succeeded.
    Ok,
    /// The call failed with this errno.
    Err(i32),
    /// The call was not made (an earlier step failed or a guard held).
    NotTried,
}

impl Call {
    /// Converts a syscall result, dropping (and so closing) any descriptor.
    pub fn of<T>(r: Result<T, i32>) -> Self {
        r.map_or_else(Self::Err, |_| Self::Ok)
    }

    /// The value of an `<name>_errno=` line: the errno, `none` when the call
    /// succeeded, `not_tried` when it was not made.
    fn errno_value(self) -> String {
        match self {
            Self::Ok => "none".to_owned(),
            Self::Err(e) => e.to_string(),
            Self::NotTried => "not_tried".to_owned(),
        }
    }

    /// Refused with `EPERM` or `EACCES`, the two answers that mean "not
    /// executable".
    const fn exec_refused(self) -> bool {
        matches!(self, Self::Err(1 | 13))
    }
}

/// A value read from the sealed memfd.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FdValue {
    Value(u32),
    Err(i32),
    NotTried,
}

impl FdValue {
    pub fn of(r: Result<u32, i32>) -> Self {
        r.map_or_else(Self::Err, Self::Value)
    }

    fn render(self, f: impl FnOnce(u32) -> String) -> String {
        match self {
            Self::Value(v) => f(v),
            Self::Err(e) => format!("errno_{e}"),
            Self::NotTried => "not_tried".to_owned(),
        }
    }
}

/// The results of the memfd probe sequence (M.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemfdObserved {
    /// `acct(NULL)`.
    pub marker_acct: Call,
    /// `memfd_create(name, SECCOMP_MARKER_FLAGS)`.
    pub marker_memfd: Call,
    /// `memfd_create(name, MFD_CLOEXEC)`.
    pub plain: Call,
    /// `memfd_create(name, MFD_CLOEXEC | MFD_ALLOW_SEALING)`.
    pub sealing: Call,
    /// `memfd_create(name, MFD_CLOEXEC | MFD_EXEC)`.
    pub exec: Call,
    /// `memfd_secret(0)`.
    pub secret: Call,
    /// `memfd_create(name, MFD_CLOEXEC | MFD_NOEXEC_SEAL)`.
    pub sealed: Call,
    /// `st_mode` of the sealed memfd.
    pub sealed_mode: FdValue,
    /// `fcntl(F_GET_SEALS)` of the sealed memfd.
    pub sealed_seals: FdValue,
    /// `fchmod(fd, 0700)` on the sealed memfd.
    pub sealed_fchmod: Call,
    /// `execveat(fd, "", argv, envp, AT_EMPTY_PATH)` on the sealed memfd.
    pub sealed_execveat: Call,
    /// `execve("/proc/self/fd/<fd>", argv, envp)` on the sealed memfd.
    pub sealed_execve: Call,
}

impl MemfdObserved {
    /// Nothing probed: every value fails its requirement.
    pub const NOT_PROBED: Self = Self {
        marker_acct: Call::NotTried,
        marker_memfd: Call::NotTried,
        plain: Call::NotTried,
        sealing: Call::NotTried,
        exec: Call::NotTried,
        secret: Call::NotTried,
        sealed: Call::NotTried,
        sealed_mode: FdValue::NotTried,
        sealed_seals: FdValue::NotTried,
        sealed_fchmod: Call::NotTried,
        sealed_execveat: Call::NotTried,
        sealed_execve: Call::NotTried,
    };
}

/// The syscalls of the memfd probe sequence: the seam between
/// [`probe_memfd`] and the kernel. Errors are raw errno values.
pub trait MemfdSys {
    /// An open memfd; dropping it closes it.
    type Fd;
    /// `memfd_create(MEMFD_NAME, flags)`, with `flags` passed unchanged.
    fn memfd_create(&mut self, flags: u32) -> Result<Self::Fd, i32>;
    /// `memfd_secret(0)`; a descriptor it returns is closed at once.
    fn memfd_secret(&mut self) -> Result<(), i32>;
    /// `acct(NULL)`.
    fn acct_off(&mut self) -> Result<(), i32>;
    /// Writes all of `bytes` to `fd`.
    fn write_all(&mut self, fd: &Self::Fd, bytes: &[u8]) -> Result<(), i32>;
    /// `fstat(fd).st_mode`.
    fn fstat_mode(&mut self, fd: &Self::Fd) -> Result<u32, i32>;
    /// `fcntl(fd, F_GET_SEALS)`.
    fn get_seals(&mut self, fd: &Self::Fd) -> Result<u32, i32>;
    /// `fchmod(fd, mode)`.
    fn fchmod(&mut self, fd: &Self::Fd, mode: u32) -> Result<(), i32>;
    /// `execveat(fd, "", argv, envp, AT_EMPTY_PATH)`.
    fn execveat_empty_path(&mut self, fd: &Self::Fd) -> Result<(), i32>;
    /// `execve("/proc/self/fd/<fd>", argv, envp)`.
    fn execve_proc_fd(&mut self, fd: &Self::Fd) -> Result<(), i32>;
}

/// Runs the memfd probe sequence of M.5.
///
/// Each create call is made with exactly the flags M.5 names; a descriptor
/// one of them unexpectedly returns is closed at once. The exec probes run
/// only on the exec-sealed memfd, only after [`EXEC_PROBE_BYTES`] were
/// written into it, and only while it has no execute bit and `fchmod` was
/// refused. A file that could be made executable is never handed to exec;
/// the check fails on its other lines instead.
pub fn probe_memfd<S: MemfdSys>(s: &mut S) -> MemfdObserved {
    let mut o = MemfdObserved {
        marker_acct: Call::of(s.acct_off()),
        marker_memfd: Call::of(s.memfd_create(SECCOMP_MARKER_FLAGS)),
        plain: Call::of(s.memfd_create(MFD_CLOEXEC)),
        sealing: Call::of(s.memfd_create(MFD_CLOEXEC | MFD_ALLOW_SEALING)),
        exec: Call::of(s.memfd_create(MFD_CLOEXEC | MFD_EXEC)),
        secret: Call::of(s.memfd_secret()),
        ..MemfdObserved::NOT_PROBED
    };
    match s.memfd_create(MFD_CLOEXEC | MFD_NOEXEC_SEAL) {
        Err(e) => o.sealed = Call::Err(e),
        Ok(fd) => {
            o.sealed = Call::Ok;
            let written = s.write_all(&fd, EXEC_PROBE_BYTES).is_ok();
            o.sealed_mode = FdValue::of(s.fstat_mode(&fd));
            o.sealed_seals = FdValue::of(s.get_seals(&fd));
            o.sealed_fchmod = Call::of(s.fchmod(&fd, FCHMOD_PROBE_MODE));
            let no_xbits = matches!(o.sealed_mode, FdValue::Value(m) if m & 0o111 == 0);
            if written && no_xbits && matches!(o.sealed_fchmod, Call::Err(_)) {
                o.sealed_execveat = Call::of(s.execveat_empty_path(&fd));
                o.sealed_execve = Call::of(s.execve_proc_fd(&fd));
            }
        }
    }
    o
}

/// Everything the self-check reads from the running process.
#[derive(Debug, Clone)]
pub struct Observed {
    pub mounts: Vec<Mount>,
    /// Mount points the process can create a file in.
    pub writable: Vec<String>,
    /// `Seccomp:` from `/proc/self/status`.
    pub seccomp_mode: Option<u8>,
    /// `NoNewPrivs:` from `/proc/self/status`.
    pub no_new_privs: Option<u8>,
    pub memfd: MemfdObserved,
    /// `/proc/sys/vm/memfd_noexec`, if readable. Reported only.
    pub memfd_noexec_sysctl: Option<u8>,
    pub core_pattern: Option<String>,
    /// `RLIMIT_CORE` soft and hard limits (`None` = unlimited).
    pub rlimit_core: (Option<u64>, Option<u64>),
    /// The namespace and mount probes (A2.2.5).
    pub ns: NsObserved,
}

/// Which mechanism stops executable anonymous files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemfdMechanism {
    /// The harness seccomp profile is proven active by both markers.
    Seccomp,
    /// No executable anonymous file could be made, but the harness profile
    /// is not proven. Fails.
    Other,
}

impl MemfdMechanism {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Seccomp => "seccomp",
            Self::Other => "other",
        }
    }
}

/// Self-check result: either every check holds, or the list of failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    pub failures: Vec<String>,
    pub mechanism: Option<MemfdMechanism>,
    /// `key=value` lines for the evidence; no paths beyond mount points.
    pub lines: Vec<String>,
}

impl Report {
    pub const fn passed(&self) -> bool {
        self.failures.is_empty()
    }
}

/// One M.5 line: its key, the observed value and the required value.
struct ProbeLine {
    key: &'static str,
    value: String,
    required: &'static str,
}

fn status_value(v: Option<u8>) -> String {
    v.map_or_else(|| "unknown".to_owned(), |v| v.to_string())
}

/// The M.5 lines, in the order of the M.5 table.
fn probe_lines(o: &Observed) -> [ProbeLine; 14] {
    let m = &o.memfd;
    let line = |key, value, required| ProbeLine { key, value, required };
    let sealed = match m.sealed {
        Call::Ok => "created".to_owned(),
        Call::Err(e) => format!("errno_{e}"),
        Call::NotTried => "not_tried".to_owned(),
    };
    [
        line("seccomp_mode", status_value(o.seccomp_mode), "2"),
        line("no_new_privs", status_value(o.no_new_privs), "1"),
        line("marker_acct_errno", m.marker_acct.errno_value(), "133"),
        line("marker_memfd_errno", m.marker_memfd.errno_value(), "131"),
        line("memfd_plain_errno", m.plain.errno_value(), "38"),
        line("memfd_sealing_errno", m.sealing.errno_value(), "38"),
        line("memfd_exec_errno", m.exec.errno_value(), "38"),
        line("memfd_secret_errno", m.secret.errno_value(), "38"),
        line("memfd_sealed", sealed, "created"),
        line(
            "memfd_sealed_xbits",
            m.sealed_mode.render(|mode| format!("{:o}", mode & 0o111)),
            "0",
        ),
        line(
            "memfd_sealed_seal_exec",
            m.sealed_seals
                .render(|s| if s & F_SEAL_EXEC == 0 { "0" } else { "1" }.to_owned()),
            "1",
        ),
        line("memfd_sealed_fchmod_errno", m.sealed_fchmod.errno_value(), "1"),
        line("memfd_sealed_execveat_errno", m.sealed_execveat.errno_value(), "1"),
        line("memfd_sealed_execve_errno", m.sealed_execve.errno_value(), "13"),
    ]
}

/// Classifies the memfd mechanism.
///
/// `None`: the probes could create an anonymous file without the exec seal,
/// or a file that was not refused for exec. Otherwise `Seccomp` when the
/// harness profile is proven active (seccomp mode 2 and both markers), and
/// `Other` when it is not. `vm.memfd_noexec` is not a mechanism here.
fn mechanism(o: &Observed) -> Option<MemfdMechanism> {
    let m = &o.memfd;
    let refused = |c: Call| matches!(c, Call::Err(_));
    let sealed_safe = match m.sealed {
        Call::Ok => {
            matches!(m.sealed_mode, FdValue::Value(mode) if mode & 0o111 == 0)
                && m.sealed_execveat.exec_refused()
                && m.sealed_execve.exec_refused()
        }
        Call::Err(_) | Call::NotTried => true,
    };
    if !(refused(m.exec) && refused(m.plain) && refused(m.sealing) && sealed_safe) {
        return None;
    }
    let profile = o.seccomp_mode == Some(2)
        && m.marker_memfd == Call::Err(SECCOMP_MARKER_ERRNO)
        && m.marker_acct == Call::Err(ACCT_MARKER_ERRNO);
    Some(if profile {
        MemfdMechanism::Seccomp
    } else {
        MemfdMechanism::Other
    })
}

/// Decodes the octal escapes `mountinfo` uses for spaces and similar.
fn unescape_mountinfo(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'\\'
            && let Some(oct) = bytes.get(i + 1..i + 4)
            && oct.iter().all(|c| (b'0'..=b'7').contains(c))
        {
            let v = oct.iter().fold(0u32, |acc, c| acc * 8 + u32::from(c - b'0'));
            out.push(u8::try_from(v).unwrap_or(b'?'));
            i += 4;
            continue;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses `/proc/self/mountinfo`.
pub fn parse_mountinfo(text: &str) -> Vec<Mount> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split(' ');
            let mount_point = fields.nth(4)?;
            let options = fields.next()?;
            Some(Mount {
                mount_point: unescape_mountinfo(mount_point),
                options: options.split(',').map(str::to_owned).collect(),
            })
        })
        .collect()
}

/// Prints each probe line and records a failure for each value that differs
/// from the required one.
fn push_probe_lines<const N: usize>(probe: [ProbeLine; N], lines: &mut Vec<String>, failures: &mut Vec<String>) {
    for l in probe {
        if l.value != l.required {
            failures.push(format!("{} is {}, required {}", l.key, l.value, l.required));
        }
        lines.push(format!("{}={}", l.key, l.value));
    }
}

/// Evaluates the observations against design 9.4, Amendment 3.1-M and
/// Amendment H1-A2. The same requirements hold in the `default` and the
/// `vm-scan` profile (A2.2.4, A2.2.5).
pub fn evaluate(o: &Observed) -> Report {
    let mut failures = Vec::new();
    let mut lines = Vec::new();

    for m in &o.mounts {
        let writable = m.has("rw") && o.writable.iter().any(|w| w == &m.mount_point);
        lines.push(format!(
            "mount={} rw={} writable={} noexec={}",
            m.mount_point,
            m.has("rw"),
            writable,
            m.has("noexec")
        ));
        if writable && !m.has("noexec") {
            failures.push(format!("writable mount without noexec: {}", m.mount_point));
        }
    }

    // memfd (M.5): exact values.
    push_probe_lines(probe_lines(o), &mut lines, &mut failures);
    lines.push(format!(
        "memfd_noexec_container={}",
        status_value(o.memfd_noexec_sysctl)
    ));
    let mechanism = mechanism(o);
    let mechanism_name = mechanism.map_or("none", MemfdMechanism::as_str);
    if mechanism != Some(MemfdMechanism::Seccomp) {
        failures.push(format!("memfd mechanism is {mechanism_name}, required seccomp"));
    }
    lines.push(format!("memfd_mechanism={mechanism_name}"));

    // Core dumps.
    if o.core_pattern.as_deref() != Some(EXPECTED_CORE_PATTERN) {
        failures.push("core_pattern is not |/bin/false".to_owned());
    }
    if o.rlimit_core != (Some(0), Some(0)) {
        failures.push("RLIMIT_CORE is not 0:0".to_owned());
    }
    lines.push(format!(
        "core_pattern_ok={} rlimit_core_ok={}",
        o.core_pattern.as_deref() == Some(EXPECTED_CORE_PATTERN),
        o.rlimit_core == (Some(0), Some(0))
    ));

    // Namespaces and mounts (A2.2.5): exact values, after the M.5 lines and
    // before the binary prints `selfcheck=`.
    push_probe_lines(ns::ns_lines(&o.ns), &mut lines, &mut failures);
    Report {
        failures,
        mechanism,
        lines,
    }
}

/// Probes the running process (Linux only).
#[cfg(target_os = "linux")]
pub fn probe() -> Observed {
    linux::probe()
}

/// Probes the running process. Off Linux nothing can be probed, so the
/// observation is the failing default and the check refuses to pass.
#[cfg(not(target_os = "linux"))]
pub const fn probe() -> Observed {
    Observed {
        mounts: Vec::new(),
        writable: Vec::new(),
        seccomp_mode: None,
        no_new_privs: None,
        memfd: MemfdObserved::NOT_PROBED,
        memfd_noexec_sysctl: None,
        core_pattern: None,
        rlimit_core: (None, None),
        ns: NsObserved::NOT_PROBED,
    }
}

/// Runs the probe and evaluates it.
pub fn run() -> Report {
    evaluate(&probe())
}

// The workspace denies unsafe code; this module opts out for the four
// syscalls rustix does not wrap (`acct`, `memfd_secret`, `execveat`,
// `execve`). Each block states why it is sound.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod linux {
    use super::{MEMFD_NAME, MemfdSys, Mount, Observed, parse_mountinfo, probe_memfd};
    use rustix::fs::{Access, MemfdFlags, Mode, OFlags};
    use std::ffi::{CStr, CString};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    /// `argv[0]` of the exec probes.
    const ARGV0: &CStr = c"prx-bench-selfcheck";

    fn last_errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    }

    /// The real syscalls.
    struct Kernel;

    impl MemfdSys for Kernel {
        type Fd = OwnedFd;

        fn memfd_create(&mut self, flags: u32) -> Result<OwnedFd, i32> {
            rustix::fs::memfd_create(MEMFD_NAME, MemfdFlags::from_bits_retain(flags))
                .map_err(rustix::io::Errno::raw_os_error)
        }

        fn memfd_secret(&mut self) -> Result<(), i32> {
            // SAFETY: memfd_secret takes one integer flags argument and reads
            // or writes no caller memory.
            let r = unsafe { libc::syscall(libc::SYS_memfd_secret, libc::c_long::from(0_i32)) };
            if r < 0 {
                return Err(last_errno());
            }
            let fd = i32::try_from(r).map_err(|_| -1)?;
            // SAFETY: the kernel has just returned this descriptor to this
            // thread and nothing else holds it; dropping the OwnedFd closes it.
            drop(unsafe { OwnedFd::from_raw_fd(fd) });
            Ok(())
        }

        fn acct_off(&mut self) -> Result<(), i32> {
            // SAFETY: acct with a null path reads no caller memory.
            let r = unsafe { libc::syscall(libc::SYS_acct, std::ptr::null::<libc::c_char>()) };
            if r < 0 { Err(last_errno()) } else { Ok(()) }
        }

        fn write_all(&mut self, fd: &OwnedFd, bytes: &[u8]) -> Result<(), i32> {
            let mut rest = bytes;
            while !rest.is_empty() {
                let n = rustix::io::write(fd, rest).map_err(rustix::io::Errno::raw_os_error)?;
                if n == 0 {
                    return Err(-1);
                }
                rest = rest.get(n..).ok_or(-1)?;
            }
            Ok(())
        }

        fn fstat_mode(&mut self, fd: &OwnedFd) -> Result<u32, i32> {
            rustix::fs::fstat(fd)
                .map(|st| st.st_mode)
                .map_err(rustix::io::Errno::raw_os_error)
        }

        fn get_seals(&mut self, fd: &OwnedFd) -> Result<u32, i32> {
            rustix::fs::fcntl_get_seals(fd)
                .map(|s| s.bits())
                .map_err(rustix::io::Errno::raw_os_error)
        }

        fn fchmod(&mut self, fd: &OwnedFd, mode: u32) -> Result<(), i32> {
            rustix::fs::fchmod(fd, Mode::from_raw_mode(mode)).map_err(rustix::io::Errno::raw_os_error)
        }

        fn execveat_empty_path(&mut self, fd: &OwnedFd) -> Result<(), i32> {
            let argv: [*const libc::c_char; 2] = [ARGV0.as_ptr(), std::ptr::null()];
            let envp: [*const libc::c_char; 1] = [std::ptr::null()];
            // SAFETY: the path, argv and envp are NUL-terminated and outlive
            // the call, and `fd` is an open descriptor. The memfd holds only
            // EXEC_PROBE_BYTES, whose interpreter does not exist, so even a
            // kernel that granted the exec fails with ENOENT before the
            // process image is replaced; the call always returns.
            let r = unsafe {
                libc::syscall(
                    libc::SYS_execveat,
                    libc::c_long::from(fd.as_raw_fd()),
                    c"".as_ptr(),
                    argv.as_ptr(),
                    envp.as_ptr(),
                    libc::c_long::from(libc::AT_EMPTY_PATH),
                )
            };
            if r < 0 { Err(last_errno()) } else { Ok(()) }
        }

        fn execve_proc_fd(&mut self, fd: &OwnedFd) -> Result<(), i32> {
            let path = CString::new(format!("/proc/self/fd/{}", fd.as_raw_fd())).map_err(|_| -1)?;
            let argv: [*const libc::c_char; 2] = [ARGV0.as_ptr(), std::ptr::null()];
            let envp: [*const libc::c_char; 1] = [std::ptr::null()];
            // SAFETY: as for execveat above: valid NUL-terminated arguments
            // that outlive the call, and a file that cannot start a program.
            let r = unsafe { libc::execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
            if r < 0 { Err(last_errno()) } else { Ok(()) }
        }
    }

    fn writable(m: &Mount) -> bool {
        let p = m.mount_point.as_str();
        if rustix::fs::access(p, Access::WRITE_OK).is_err() {
            return false;
        }
        // An unnamed temporary file proves the directory accepts new files
        // even where `access` is unreliable; it vanishes on close.
        match rustix::fs::open(
            p,
            OFlags::WRONLY | OFlags::TMPFILE | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        ) {
            Ok(_) => true,
            // Directories that do not support O_TMPFILE still count as
            // writable when `access` says so.
            Err(e) => e != rustix::io::Errno::ACCESS && e != rustix::io::Errno::ROFS && e != rustix::io::Errno::PERM,
        }
    }

    fn status_field(name: &str) -> Option<u8> {
        let text = std::fs::read_to_string("/proc/self/status").ok()?;
        text.lines()
            .find_map(|l| l.strip_prefix(name))
            .and_then(|v| v.trim().parse().ok())
    }

    pub fn probe() -> Observed {
        let mounts = parse_mountinfo(&std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default());
        let writable_points = mounts
            .iter()
            .filter(|m| m.options.iter().any(|o| o == "rw") && writable(m))
            .map(|m| m.mount_point.clone())
            .collect();
        let rl = rustix::process::getrlimit(rustix::process::Resource::Core);
        Observed {
            mounts,
            writable: writable_points,
            seccomp_mode: status_field("Seccomp:"),
            no_new_privs: status_field("NoNewPrivs:"),
            memfd: probe_memfd(&mut Kernel),
            memfd_noexec_sysctl: std::fs::read_to_string("/proc/sys/vm/memfd_noexec")
                .ok()
                .and_then(|s| s.trim().parse().ok()),
            core_pattern: std::fs::read_to_string("/proc/sys/kernel/core_pattern")
                .ok()
                .map(|s| s.trim_end_matches('\n').to_owned()),
            rlimit_core: (rl.current, rl.maximum),
            ns: crate::ns::probe(),
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::ns::tests::{FakeNs, REQUIRED_NS_LINES};
    use super::*;
    use std::cell::Cell;
    use std::collections::BTreeMap;
    use std::rc::Rc;

    const MOUNTINFO: &str = "\
22 1 0:20 / / ro,relatime - overlay overlay rw,lowerdir=/x
23 22 0:21 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
24 22 0:22 / /work rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,size=8g
25 22 0:23 / /results rw,nosuid,nodev,relatime - xfs /dev/vda rw
26 22 0:24 / /corpus ro,nosuid,nodev,noexec - xfs /dev/vda rw
27 22 0:25 / /dev rw,nosuid - tmpfs tmpfs rw
28 22 0:26 / /my\\040dir rw,relatime - tmpfs tmpfs rw
";

    /// The M.5 lines a `default` container must print, in order.
    const REQUIRED_LINES: [&str; 14] = [
        "seccomp_mode=2",
        "no_new_privs=1",
        "marker_acct_errno=133",
        "marker_memfd_errno=131",
        "memfd_plain_errno=38",
        "memfd_sealing_errno=38",
        "memfd_exec_errno=38",
        "memfd_secret_errno=38",
        "memfd_sealed=created",
        "memfd_sealed_xbits=0",
        "memfd_sealed_seal_exec=1",
        "memfd_sealed_fchmod_errno=1",
        "memfd_sealed_execveat_errno=1",
        "memfd_sealed_execve_errno=13",
    ];

    /// A descriptor of the fake kernel; counts open descriptors.
    struct FakeFd(Rc<Cell<usize>>);

    impl Drop for FakeFd {
        fn drop(&mut self) {
            self.0.set(self.0.get() - 1);
        }
    }

    /// A fake kernel answering like the harness container under
    /// `prx-bench.json` at `vm.memfd_noexec=0`, unless a test changes it.
    struct Fake {
        calls: Vec<String>,
        open: Rc<Cell<usize>>,
        creates: BTreeMap<u32, Result<(), i32>>,
        acct: Result<(), i32>,
        secret: Result<(), i32>,
        write: Result<(), i32>,
        mode: Result<u32, i32>,
        seals: Result<u32, i32>,
        fchmod: Result<(), i32>,
        execveat: Result<(), i32>,
        execve: Result<(), i32>,
    }

    impl Fake {
        fn harness() -> Self {
            Self {
                calls: Vec::new(),
                open: Rc::new(Cell::new(0)),
                creates: BTreeMap::from([
                    (SECCOMP_MARKER_FLAGS, Err(131)),
                    (MFD_CLOEXEC, Err(38)),
                    (MFD_CLOEXEC | MFD_ALLOW_SEALING, Err(38)),
                    (MFD_CLOEXEC | MFD_EXEC, Err(38)),
                    (MFD_CLOEXEC | MFD_NOEXEC_SEAL, Ok(())),
                ]),
                acct: Err(133),
                secret: Err(38),
                write: Ok(()),
                mode: Ok(0o100_666),
                seals: Ok(F_SEAL_EXEC),
                fchmod: Err(1),
                execveat: Err(1),
                execve: Err(13),
            }
        }

        /// A host kernel at `vm.memfd_noexec=0` with no seccomp filter:
        /// every create succeeds.
        fn unfiltered() -> Self {
            let mut f = Self::harness();
            for v in f.creates.values_mut() {
                *v = Ok(());
            }
            f.creates.insert(SECCOMP_MARKER_FLAGS, Err(22));
            f.acct = Err(1);
            f.secret = Ok(());
            f.execveat = Err(13);
            f
        }
    }

    impl MemfdSys for Fake {
        type Fd = FakeFd;

        fn memfd_create(&mut self, flags: u32) -> Result<FakeFd, i32> {
            self.calls.push(format!("memfd_create {flags:#x}"));
            self.creates.get(&flags).copied().unwrap_or(Err(22))?;
            self.open.set(self.open.get() + 1);
            Ok(FakeFd(Rc::clone(&self.open)))
        }
        fn memfd_secret(&mut self) -> Result<(), i32> {
            self.calls.push("memfd_secret".into());
            self.secret
        }
        fn acct_off(&mut self) -> Result<(), i32> {
            self.calls.push("acct".into());
            self.acct
        }
        fn write_all(&mut self, _: &FakeFd, bytes: &[u8]) -> Result<(), i32> {
            self.calls
                .push(format!("write {}", String::from_utf8_lossy(bytes).escape_debug()));
            self.write
        }
        fn fstat_mode(&mut self, _: &FakeFd) -> Result<u32, i32> {
            self.calls.push("fstat".into());
            self.mode
        }
        fn get_seals(&mut self, _: &FakeFd) -> Result<u32, i32> {
            self.calls.push("get_seals".into());
            self.seals
        }
        fn fchmod(&mut self, _: &FakeFd, mode: u32) -> Result<(), i32> {
            self.calls.push(format!("fchmod {mode:o}"));
            self.fchmod
        }
        fn execveat_empty_path(&mut self, _: &FakeFd) -> Result<(), i32> {
            self.calls.push("execveat".into());
            self.execveat
        }
        fn execve_proc_fd(&mut self, _: &FakeFd) -> Result<(), i32> {
            self.calls.push("execve".into());
            self.execve
        }
    }

    fn observed(memfd: MemfdObserved) -> Observed {
        Observed {
            mounts: parse_mountinfo(MOUNTINFO),
            writable: vec!["/work".into()],
            seccomp_mode: Some(2),
            no_new_privs: Some(1),
            memfd,
            memfd_noexec_sysctl: Some(0),
            core_pattern: Some(EXPECTED_CORE_PATTERN.into()),
            rlimit_core: (Some(0), Some(0)),
            ns: probe_ns(&mut FakeNs::harness()),
        }
    }

    fn good() -> Observed {
        observed(probe_memfd(&mut Fake::harness()))
    }

    /// The lines after the mount table.
    fn probe_output(r: &Report) -> Vec<&str> {
        r.lines
            .iter()
            .map(String::as_str)
            .filter(|l| !l.starts_with("mount="))
            .collect()
    }

    /// Preflight matches `^<key>=` and requires each key exactly once.
    fn assert_each_key_once(r: &Report, required: &[&str]) {
        for l in required {
            let key = format!("{}=", l.split('=').next().unwrap());
            assert_eq!(r.lines.iter().filter(|x| x.starts_with(&key)).count(), 1, "{key}");
            assert_eq!(r.lines.iter().filter(|x| x == l).count(), 1, "{l}");
        }
    }

    #[test]
    fn parses_mountinfo_with_escapes() {
        let m = parse_mountinfo(MOUNTINFO);
        assert_eq!(m.len(), 7);
        assert_eq!(m[6].mount_point, "/my dir");
        assert!(m[2].has("noexec"));
    }

    #[test]
    fn passes_when_everything_holds() {
        let r = evaluate(&good());
        assert!(r.passed(), "{:?}", r.failures);
        assert_eq!(r.mechanism, Some(MemfdMechanism::Seccomp));
    }

    #[test]
    fn selfcheck_prints_the_exact_m5_lines() {
        let r = evaluate(&good());
        let out = probe_output(&r);
        let mut want: Vec<&str> = REQUIRED_LINES.to_vec();
        want.extend(["memfd_noexec_container=0", "memfd_mechanism=seccomp"]);
        assert_eq!(out[..16], want[..]);
        let mut required = REQUIRED_LINES.to_vec();
        required.push("memfd_mechanism=seccomp");
        assert_each_key_once(&r, &required);
    }

    #[test]
    fn selfcheck_prints_the_exact_ns_lines() {
        let r = evaluate(&good());
        let out = probe_output(&r);
        // The ns lines come last, after the M.5 lines and the core line.
        assert_eq!(out[16], "core_pattern_ok=true rlimit_core_ok=true");
        assert_eq!(out[17..], REQUIRED_NS_LINES[..]);
        assert_eq!(out.len(), 16 + 1 + 22);
        assert_each_key_once(&r, &REQUIRED_NS_LINES);
    }

    #[test]
    fn selfcheck_requires_exact_ns_probe_values() {
        type Set = fn(&mut NsObserved, Call);
        // Per line: the field, and a wrong value that a kernel without the
        // rule gives (for the controls, which give the required value with or
        // without the rule, the value of a refused clone or spawn instead).
        let cases: [(&str, Set, Call); 22] = [
            ("thread_spawn", |n, c| n.thread_spawn = c, Call::Err(11)),
            ("process_spawn_errno", |n, c| n.process_spawn = c, Call::Err(38)),
            ("clone_control_errno", |n, c| n.clone_control = c, Call::Err(38)),
            ("clone_new_errnos", |n, c| n.clone_new = [c; 7], Call::Err(22)),
            ("clone3_errno", |n, c| n.clone3 = c, Call::Err(22)),
            ("unshare_userns_errno", |n, c| n.unshare_userns = c, Call::Err(22)),
            ("setns_errno", |n, c| n.setns = c, Call::Err(9)),
            ("mount_tmpfs_errno", |n, c| n.mount_tmpfs = c, Call::Err(2)),
            ("umount2_errno", |n, c| n.umount2 = c, Call::Err(1)),
            ("pivot_root_errno", |n, c| n.pivot_root = c, Call::Err(1)),
            ("fsopen_errno", |n, c| n.fsopen = c, Call::Err(1)),
            ("fsconfig_errno", |n, c| n.fsconfig = c, Call::Err(9)),
            ("fsmount_errno", |n, c| n.fsmount = c, Call::Err(9)),
            ("fspick_errno", |n, c| n.fspick = c, Call::Err(2)),
            ("move_mount_errno", |n, c| n.move_mount = c, Call::Err(2)),
            ("open_tree_errno", |n, c| n.open_tree = c, Call::Err(2)),
            ("mount_setattr_errno", |n, c| n.mount_setattr = c, Call::Err(22)),
            ("keyctl_errno", |n, c| n.keyctl = c, Call::Err(95)),
            ("ptrace_errno", |n, c| n.ptrace = c, Call::Err(1)),
            ("process_vm_readv_errno", |n, c| n.process_vm_readv = c, Call::Ok),
            ("process_vm_writev_errno", |n, c| n.process_vm_writev = c, Call::Ok),
            ("open_by_handle_at_errno", |n, c| n.open_by_handle_at = c, Call::Err(9)),
        ];
        for (key, set, without_rule) in cases {
            let required = REQUIRED_NS_LINES
                .iter()
                .find_map(|l| l.strip_prefix(&format!("{key}=")))
                .unwrap();
            for wrong in [without_rule, Call::NotTried] {
                let mut o = good();
                set(&mut o.ns, wrong);
                let r = evaluate(&o);
                assert!(!r.passed(), "{key} {wrong:?}");
                let line = r.lines.iter().find(|l| l.starts_with(&format!("{key}="))).unwrap();
                let value = line.split_once('=').unwrap().1;
                assert_ne!(value, required, "{key}");
                assert_eq!(
                    r.failures,
                    vec![format!("{key} is {value}, required {required}")],
                    "{key}"
                );
            }
        }
    }

    #[test]
    fn probe_sequence_uses_exact_flags_and_order() {
        let mut k = Fake::harness();
        let o = probe_memfd(&mut k);
        assert_eq!(
            k.calls,
            [
                "acct",
                "memfd_create 0x40000000",
                "memfd_create 0x1",
                "memfd_create 0x3",
                "memfd_create 0x11",
                "memfd_secret",
                "memfd_create 0x9",
                "write #!/nonexistent/prx-bench-selfcheck\\n",
                "fstat",
                "get_seals",
                "fchmod 700",
                "execveat",
                "execve",
            ]
        );
        assert_eq!(k.open.get(), 0, "every probe descriptor is closed");
        assert_eq!(o.marker_memfd, Call::Err(131));
        assert_eq!(o.sealed_execve, Call::Err(13));
    }

    #[test]
    fn unexpected_descriptors_are_closed() {
        let mut k = Fake::unfiltered();
        let o = probe_memfd(&mut k);
        assert_eq!(o.plain, Call::Ok);
        assert_eq!(o.exec, Call::Ok);
        assert_eq!(k.open.get(), 0);
    }

    #[test]
    fn exec_probes_never_run_on_an_executable_or_unwritten_memfd() {
        let no_exec = |k: &Fake| !k.calls.iter().any(|c| c.starts_with("exec"));

        // fchmod succeeded: the file could be made executable.
        let mut k = Fake::harness();
        k.fchmod = Ok(());
        let o = probe_memfd(&mut k);
        assert!(no_exec(&k));
        assert_eq!((o.sealed_execveat, o.sealed_execve), (Call::NotTried, Call::NotTried));

        // An execute bit is set.
        let mut k = Fake::harness();
        k.mode = Ok(0o100_755);
        probe_memfd(&mut k);
        assert!(no_exec(&k));

        // The mode could not be read.
        let mut k = Fake::harness();
        k.mode = Err(9);
        probe_memfd(&mut k);
        assert!(no_exec(&k));

        // The probe bytes could not be written.
        let mut k = Fake::harness();
        k.write = Err(28);
        probe_memfd(&mut k);
        assert!(no_exec(&k));

        // The sealed memfd was refused: nothing follows the create.
        let mut k = Fake::harness();
        k.creates.insert(MFD_CLOEXEC | MFD_NOEXEC_SEAL, Err(38));
        let o = probe_memfd(&mut k);
        assert_eq!(k.calls.last().map(String::as_str), Some("memfd_create 0x9"));
        assert_eq!(o.sealed, Call::Err(38));
        let r = evaluate(&observed(o));
        assert!(!r.passed());
        assert!(r.lines.iter().any(|l| l == "memfd_sealed=errno_38"));
        assert!(r.lines.iter().any(|l| l == "memfd_sealed_execve_errno=not_tried"));
    }

    #[test]
    fn selfcheck_requires_exact_memfd_probe_values() {
        type Mutation = (&'static str, &'static str, fn(&mut Observed));
        let cases: [Mutation; 14] = [
            ("seccomp_mode", "0", |o| o.seccomp_mode = Some(0)),
            ("no_new_privs", "unknown", |o| o.no_new_privs = None),
            ("marker_acct_errno", "1", |o| o.memfd.marker_acct = Call::Err(1)),
            ("marker_memfd_errno", "22", |o| o.memfd.marker_memfd = Call::Err(22)),
            ("memfd_plain_errno", "1", |o| o.memfd.plain = Call::Err(1)),
            ("memfd_sealing_errno", "none", |o| o.memfd.sealing = Call::Ok),
            ("memfd_exec_errno", "13", |o| o.memfd.exec = Call::Err(13)),
            ("memfd_secret_errno", "none", |o| o.memfd.secret = Call::Ok),
            ("memfd_sealed", "errno_22", |o| o.memfd.sealed = Call::Err(22)),
            ("memfd_sealed_xbits", "100", |o| {
                o.memfd.sealed_mode = FdValue::Value(0o100_766);
            }),
            ("memfd_sealed_seal_exec", "0", |o| {
                o.memfd.sealed_seals = FdValue::Value(0);
            }),
            ("memfd_sealed_fchmod_errno", "none", |o| {
                o.memfd.sealed_fchmod = Call::Ok;
            }),
            ("memfd_sealed_execveat_errno", "13", |o| {
                o.memfd.sealed_execveat = Call::Err(13);
            }),
            ("memfd_sealed_execve_errno", "1", |o| {
                o.memfd.sealed_execve = Call::Err(1);
            }),
        ];
        for (key, value, mutate) in cases {
            let mut o = good();
            mutate(&mut o);
            let r = evaluate(&o);
            assert!(!r.passed(), "{key}");
            let line = format!("{key}={value}");
            assert!(r.lines.contains(&line), "{key}: {:?}", r.lines);
            let want = REQUIRED_LINES
                .iter()
                .find(|l| l.starts_with(&format!("{key}=")))
                .unwrap();
            let required = want.split('=').nth(1).unwrap();
            assert!(
                r.failures.contains(&format!("{key} is {value}, required {required}")),
                "{key}: {:?}",
                r.failures
            );
        }
    }

    #[test]
    fn selfcheck_reports_memfd_mechanism() {
        // The harness profile proven by both markers: the only passing mechanism.
        let r = evaluate(&good());
        assert_eq!(r.mechanism, Some(MemfdMechanism::Seccomp));
        assert!(r.lines.iter().any(|l| l == "memfd_mechanism=seccomp"));

        // A seccomp filter refuses every memfd, but the markers do not answer:
        // not the harness profile.
        let mut o = good();
        o.memfd.marker_memfd = Call::Err(38);
        o.memfd.marker_acct = Call::Err(38);
        let r = evaluate(&o);
        assert_eq!(r.mechanism, Some(MemfdMechanism::Other));
        assert!(r.lines.iter().any(|l| l == "memfd_mechanism=other"));
        assert!(
            r.failures
                .contains(&"memfd mechanism is other, required seccomp".to_owned())
        );

        // One marker alone does not prove the profile.
        let mut o = good();
        o.memfd.marker_acct = Call::Err(1);
        assert_eq!(evaluate(&o).mechanism, Some(MemfdMechanism::Other));

        // Markers right but no seccomp filter reported.
        let mut o = good();
        o.seccomp_mode = Some(0);
        assert_eq!(evaluate(&o).mechanism, Some(MemfdMechanism::Other));
    }

    #[test]
    fn selfcheck_rejects_sysctl_only_mechanism() {
        // `vm.memfd_noexec=2` under podman's default profile: the kernel
        // forces the exec seal, but no harness profile is active.
        let mut k = Fake::unfiltered();
        k.creates.insert(MFD_CLOEXEC | MFD_EXEC, Err(13));
        let mut o = observed(probe_memfd(&mut k));
        o.memfd_noexec_sysctl = Some(2);
        let r = evaluate(&o);
        assert!(!r.passed());
        assert_ne!(r.mechanism, Some(MemfdMechanism::Seccomp));
        assert!(r.lines.iter().any(|l| l == "memfd_noexec_container=2"));
        assert!(r.failures.iter().any(|f| f.starts_with("memfd mechanism is ")));

        // Even if every create were refused, the value 2 alone does not pass.
        let mut o = good();
        o.memfd_noexec_sysctl = Some(2);
        o.memfd.marker_memfd = Call::Err(22);
        o.memfd.marker_acct = Call::Err(1);
        let r = evaluate(&o);
        assert!(!r.passed());
        assert_eq!(r.mechanism, Some(MemfdMechanism::Other));

        // The sysctl value is reported only: value 2 with the profile proven
        // still passes on the exact lines.
        let mut o = good();
        o.memfd_noexec_sysctl = Some(2);
        assert!(evaluate(&o).passed());
    }

    #[test]
    fn selfcheck_rejects_executable_memfd() {
        let mut o = good();
        o.memfd.exec = Call::Ok;
        let r = evaluate(&o);
        assert!(!r.passed());
        assert_eq!(r.mechanism, None);
        assert!(r.lines.iter().any(|l| l == "memfd_mechanism=none"));

        let mut o = good();
        o.memfd.plain = Call::Ok;
        assert_eq!(evaluate(&o).mechanism, None);

        // The kernel accepted the sealed file for exec (ENOENT from the
        // missing interpreter).
        let mut o = good();
        o.memfd.sealed_execve = Call::Err(2);
        let r = evaluate(&o);
        assert!(!r.passed());
        assert_eq!(r.mechanism, None);

        // An unfiltered host kernel at value 0.
        let r = evaluate(&observed(probe_memfd(&mut Fake::unfiltered())));
        assert!(!r.passed());
        assert_eq!(r.mechanism, None);
    }

    #[test]
    fn vm_scan_requires_memfd_and_ns_values() {
        // `sweep` and `leak-scan` run the same check as every other step
        // (`run()`, no profile argument). Under prx-bench.json a vm-scan
        // container (root, DAC_READ_SEARCH) gives the same values and passes.
        assert!(evaluate(&good()).passed());

        // A vm-scan container under podman's default profile at value 0 fails
        // on the memfd lines and on every ns line except the three controls.
        let mut k = FakeNs::unfiltered();
        k.results.insert("open_by_handle_at".to_owned(), Err(9));
        let mut o = observed(probe_memfd(&mut Fake::unfiltered()));
        o.ns = probe_ns(&mut k);
        let r = evaluate(&o);
        assert!(!r.passed());
        assert!(
            r.failures
                .contains(&"memfd_plain_errno is none, required 38".to_owned())
        );
        assert!(
            r.failures
                .contains(&"open_by_handle_at_errno is 9, required 38".to_owned())
        );
        let ns_failures = r
            .failures
            .iter()
            .filter(|f| {
                REQUIRED_NS_LINES
                    .iter()
                    .any(|l| f.starts_with(&format!("{} is", l.split('=').next().unwrap())))
            })
            .count();
        assert_eq!(ns_failures, 19, "{:?}", r.failures);

        // The memfd lines alone, or the ns lines alone, are not enough.
        let mut o = good();
        o.memfd = probe_memfd(&mut Fake::unfiltered());
        assert!(!evaluate(&o).passed());
        let mut o = good();
        o.ns = probe_ns(&mut FakeNs::unfiltered());
        assert!(!evaluate(&o).passed());
    }

    #[test]
    fn mount_selfcheck_rejects_exec_writable_mount() {
        let mut o = good();
        o.writable.push("/results".into());
        let r = evaluate(&o);
        assert!(!r.passed());
        assert_eq!(r.failures, vec!["writable mount without noexec: /results".to_owned()]);
        // `/dev` is rw without noexec, but not writable by the process.
        let mut o = good();
        o.writable.push("/dev".into());
        assert!(!evaluate(&o).passed());
        assert!(evaluate(&good()).passed());
    }

    #[test]
    fn selfcheck_rejects_core_pattern_or_rlimit() {
        let mut o = good();
        o.core_pattern = Some("|/usr/lib/systemd/systemd-coredump %P".into());
        assert!(!evaluate(&o).passed());
        let mut o = good();
        o.core_pattern = None;
        assert!(!evaluate(&o).passed());
        let mut o = good();
        o.rlimit_core = (Some(0), None);
        assert!(!evaluate(&o).passed());
        let mut o = good();
        o.rlimit_core = (Some(4096), Some(4096));
        assert_eq!(evaluate(&o).failures, vec!["RLIMIT_CORE is not 0:0".to_owned()]);
    }

    #[test]
    fn not_probed_never_passes() {
        let mut o = observed(MemfdObserved::NOT_PROBED);
        o.ns = NsObserved::NOT_PROBED;
        let r = evaluate(&o);
        assert!(!r.passed());
        assert_eq!(r.failures.len(), 12 + 1 + 22, "{:?}", r.failures);
    }

    #[test]
    fn off_linux_probe_never_passes() {
        if cfg!(not(target_os = "linux")) {
            assert!(!run().passed());
        }
    }

    // The real probes run only in the harness container (design 9.4); never
    // on a developer or CI host. Run there with `--ignored`.
    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "runs the real syscall probes; harness container only"]
    fn linux_probe_runs_and_reports() {
        let r = run();
        assert!(r.lines.iter().any(|l| l.starts_with("memfd_mechanism=")));
        for l in REQUIRED_NS_LINES {
            let key = format!("{}=", l.split('=').next().unwrap());
            assert_eq!(r.lines.iter().filter(|x| x.starts_with(&key)).count(), 1, "{key}");
        }
    }
}
