//! Mount, memfd and core-dump self-check (design P010-H 9.4, M2, R2-F1, R3-F5).
//!
//! Shared by `prx-bench-scan` and `prx-bench-tool`.
//!
//! At start-up the harness reads `/proc/self/mountinfo` and requires
//! `noexec` on every read-write mount it can create a file in. It also
//! requires that no executable anonymous file can be made, that
//! `core_pattern` is `|/bin/false`, and that `RLIMIT_CORE` is 0:0. It
//! records which memfd mechanism is active.
//!
//! The evaluation is split from the probing: [`evaluate`] is a pure
//! function over [`Observed`], which the Linux probe ([`probe`]) fills from
//! the running container. The unit tests drive [`evaluate`] with synthetic
//! observations; the probe itself is exercised in the scan container.
//!
//! The seccomp marker is a contract with the harness seccomp profile
//! `prx-bench.json` (design 3.4): `memfd_create` called with exactly the
//! flags [`SECCOMP_MARKER_FLAGS`] answers with errno [`SECCOMP_MARKER_ERRNO`]
//! when the profile is active. Without the profile the kernel answers
//! `EINVAL` for the unknown flag bit.

/// `MFD_NOEXEC_SEAL | 0x4000_0000`: the marker call's flags.
///
/// Design P010-H 3.4: the marker rule of the harness seccomp profile
/// `prx-bench.json`. The value was fixed in H1 and is written into the
/// profile by `ops/bench/make-seccomp.sh`.
///
/// The unknown high bit makes the kernel refuse the call when no profile intercepts it,
/// and `MFD_NOEXEC_SEAL` keeps the call out of the profile's deny rule.
pub const SECCOMP_MARKER_FLAGS: u32 = 0x0008 | 0x4000_0000;
/// `ENOTRECOVERABLE`: the distinct errno of the profile's marker rule (design
/// P010-H 3.4).
pub const SECCOMP_MARKER_ERRNO: i32 = 131;
/// The only accepted `core_pattern`.
pub const EXPECTED_CORE_PATTERN: &str = "|/bin/false";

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

/// Outcome of one memfd probe step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemfdProbe {
    /// The call failed with this errno.
    Refused(i32),
    /// The call succeeded.
    Created,
}

/// Outcome of trying to execute an anonymous file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecProbe {
    /// `execve` refused with `EACCES` or `EPERM`: no execute permission.
    Refused,
    /// The kernel accepted the file for execution (it then failed for
    /// another reason, such as the missing interpreter).
    Accepted(i32),
    /// No file to try (the create step was refused).
    NotTried,
}

/// Everything the self-check reads from the running process.
#[derive(Debug, Clone)]
pub struct Observed {
    pub mounts: Vec<Mount>,
    /// Mount points the process can create a file in.
    pub writable: Vec<String>,
    /// `memfd_create(MFD_EXEC)`.
    pub memfd_exec: MemfdProbe,
    /// `memfd_create` without `MFD_NOEXEC_SEAL`.
    pub memfd_plain: MemfdProbe,
    /// Executing the plain memfd through `/proc/self/fd/<n>`.
    pub memfd_plain_exec: ExecProbe,
    /// The seccomp marker call.
    pub marker: MemfdProbe,
    /// `/proc/sys/vm/memfd_noexec`, if readable.
    pub memfd_noexec_sysctl: Option<u8>,
    /// `Seccomp:` from `/proc/self/status`.
    pub seccomp_mode: Option<u8>,
    pub core_pattern: Option<String>,
    /// `RLIMIT_CORE` soft and hard limits (`None` = unlimited).
    pub rlimit_core: (Option<u64>, Option<u64>),
}

/// Which mechanism stops executable anonymous files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemfdMechanism {
    Sysctl,
    Seccomp,
    Both,
    /// The behaviour holds, but neither known mechanism is visible.
    Other,
}

impl MemfdMechanism {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sysctl => "sysctl",
            Self::Seccomp => "seccomp",
            Self::Both => "both",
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

/// Evaluates the observations against design 9.4.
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

    // memfd behaviour (R3-F5): no executable anonymous file can be made.
    let exec_ok = matches!(o.memfd_exec, MemfdProbe::Refused(_));
    if !exec_ok {
        failures.push("memfd_create(MFD_EXEC) succeeded".to_owned());
    }
    let plain_ok = match (o.memfd_plain, o.memfd_plain_exec) {
        (MemfdProbe::Refused(_), _) | (MemfdProbe::Created, ExecProbe::Refused) => true,
        (MemfdProbe::Created, ExecProbe::Accepted(_) | ExecProbe::NotTried) => false,
    };
    if !plain_ok {
        failures.push("memfd_create without MFD_NOEXEC_SEAL yields an executable file".to_owned());
    }
    let sysctl = o.memfd_noexec_sysctl == Some(2);
    let seccomp = o.seccomp_mode == Some(2) && o.marker == MemfdProbe::Refused(SECCOMP_MARKER_ERRNO);
    let mechanism = if exec_ok && plain_ok {
        Some(match (sysctl, seccomp) {
            (true, true) => MemfdMechanism::Both,
            (true, false) => MemfdMechanism::Sysctl,
            (false, true) => MemfdMechanism::Seccomp,
            (false, false) => MemfdMechanism::Other,
        })
    } else {
        None
    };
    lines.push(format!(
        "memfd_exec={:?} memfd_plain={:?} memfd_plain_exec={:?} memfd_noexec={} seccomp={} marker={:?}",
        o.memfd_exec,
        o.memfd_plain,
        o.memfd_plain_exec,
        o.memfd_noexec_sysctl
            .map_or_else(|| "unknown".to_owned(), |v| v.to_string()),
        o.seccomp_mode.map_or_else(|| "unknown".to_owned(), |v| v.to_string()),
        o.marker,
    ));
    lines.push(format!(
        "memfd_mechanism={}",
        mechanism.map_or("none", MemfdMechanism::as_str)
    ));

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
        memfd_exec: MemfdProbe::Created,
        memfd_plain: MemfdProbe::Created,
        memfd_plain_exec: ExecProbe::NotTried,
        marker: MemfdProbe::Created,
        memfd_noexec_sysctl: None,
        seccomp_mode: None,
        core_pattern: None,
        rlimit_core: (None, None),
    }
}

/// Runs the probe and evaluates it.
pub fn run() -> Report {
    evaluate(&probe())
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{ExecProbe, MemfdProbe, Mount, Observed, SECCOMP_MARKER_FLAGS, parse_mountinfo};
    use rustix::fs::{Access, MemfdFlags, Mode, OFlags};
    use std::io::Write as _;
    use std::os::fd::AsRawFd;

    fn memfd(flags: MemfdFlags) -> (MemfdProbe, Option<std::fs::File>) {
        match rustix::fs::memfd_create("prx-bench-selfcheck", flags) {
            Ok(fd) => (MemfdProbe::Created, Some(std::fs::File::from(fd))),
            Err(e) => (MemfdProbe::Refused(e.raw_os_error()), None),
        }
    }

    /// Tries to execute an anonymous file holding a script line whose
    /// interpreter does not exist. If the kernel grants execute permission,
    /// the attempt fails with `ENOENT` (or `ENOEXEC`); if it refuses, with
    /// `EACCES` or `EPERM`. Nothing can run either way.
    fn try_exec(file: &mut std::fs::File) -> ExecProbe {
        if file.write_all(b"#!/nonexistent/prx-bench-selfcheck\n").is_err() {
            return ExecProbe::NotTried;
        }
        let path = format!("/proc/self/fd/{}", file.as_raw_fd());
        match std::process::Command::new(path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
        {
            Ok(mut child) => {
                let _ = child.kill();
                let _ = child.wait();
                ExecProbe::Accepted(0)
            }
            Err(e) => match e.raw_os_error() {
                Some(13 | 1) => ExecProbe::Refused,
                Some(code) => ExecProbe::Accepted(code),
                None => ExecProbe::Accepted(-1),
            },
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
        let (memfd_exec, _f) = memfd(MemfdFlags::CLOEXEC | MemfdFlags::EXEC);
        let (memfd_plain, plain) = memfd(MemfdFlags::empty());
        let memfd_plain_exec = plain.map_or(ExecProbe::NotTried, |mut f| try_exec(&mut f));
        let (marker, _m) = memfd(MemfdFlags::from_bits_retain(SECCOMP_MARKER_FLAGS) | MemfdFlags::CLOEXEC);
        let rl = rustix::process::getrlimit(rustix::process::Resource::Core);
        Observed {
            mounts,
            writable: writable_points,
            memfd_exec,
            memfd_plain,
            memfd_plain_exec,
            marker,
            memfd_noexec_sysctl: std::fs::read_to_string("/proc/sys/vm/memfd_noexec")
                .ok()
                .and_then(|s| s.trim().parse().ok()),
            seccomp_mode: status_field("Seccomp:"),
            core_pattern: std::fs::read_to_string("/proc/sys/kernel/core_pattern")
                .ok()
                .map(|s| s.trim_end_matches('\n').to_owned()),
            rlimit_core: (rl.current, rl.maximum),
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
mod tests {
    use super::*;

    const MOUNTINFO: &str = "\
22 1 0:20 / / ro,relatime - overlay overlay rw,lowerdir=/x
23 22 0:21 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw
24 22 0:22 / /work rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,size=8g
25 22 0:23 / /results rw,nosuid,nodev,relatime - xfs /dev/vda rw
26 22 0:24 / /corpus ro,nosuid,nodev,noexec - xfs /dev/vda rw
27 22 0:25 / /dev rw,nosuid - tmpfs tmpfs rw
28 22 0:26 / /my\\040dir rw,relatime - tmpfs tmpfs rw
";

    fn good() -> Observed {
        Observed {
            mounts: parse_mountinfo(MOUNTINFO),
            writable: vec!["/work".into()],
            memfd_exec: MemfdProbe::Refused(1),
            memfd_plain: MemfdProbe::Refused(1),
            memfd_plain_exec: ExecProbe::NotTried,
            marker: MemfdProbe::Refused(SECCOMP_MARKER_ERRNO),
            memfd_noexec_sysctl: Some(2),
            seccomp_mode: Some(2),
            core_pattern: Some(EXPECTED_CORE_PATTERN.into()),
            rlimit_core: (Some(0), Some(0)),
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
        assert_eq!(r.mechanism, Some(MemfdMechanism::Both));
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
    fn selfcheck_rejects_executable_memfd() {
        let mut o = good();
        o.memfd_exec = MemfdProbe::Created;
        assert!(!evaluate(&o).passed());

        // Plain memfd created and the kernel accepted it for execution.
        let mut o = good();
        o.memfd_plain = MemfdProbe::Created;
        o.memfd_plain_exec = ExecProbe::Accepted(2);
        let r = evaluate(&o);
        assert!(!r.passed());
        assert_eq!(r.mechanism, None);

        // Plain memfd created but execution refused: passes.
        let mut o = good();
        o.memfd_plain = MemfdProbe::Created;
        o.memfd_plain_exec = ExecProbe::Refused;
        assert!(evaluate(&o).passed());
    }

    #[test]
    fn selfcheck_reports_memfd_mechanism() {
        let mut o = good();
        o.seccomp_mode = Some(0);
        o.marker = MemfdProbe::Refused(22);
        let r = evaluate(&o);
        assert_eq!(r.mechanism, Some(MemfdMechanism::Sysctl));
        assert!(r.lines.iter().any(|l| l == "memfd_mechanism=sysctl"));

        let mut o = good();
        o.memfd_noexec_sysctl = Some(1);
        assert_eq!(evaluate(&o).mechanism, Some(MemfdMechanism::Seccomp));

        // Seccomp filter present but the marker answers with another errno:
        // the harness profile is not the active one.
        let mut o = good();
        o.memfd_noexec_sysctl = Some(1);
        o.marker = MemfdProbe::Refused(1);
        assert_eq!(evaluate(&o).mechanism, Some(MemfdMechanism::Other));
    }

    #[test]
    fn off_linux_probe_never_passes() {
        if cfg!(not(target_os = "linux")) {
            assert!(!run().passed());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_probe_runs_and_reports() {
        // On a developer or CI host the probe usually fails (memfd is
        // executable there); it must still produce a report without panic.
        let r = run();
        assert!(r.lines.iter().any(|l| l.starts_with("memfd_mechanism=")));
    }
}
