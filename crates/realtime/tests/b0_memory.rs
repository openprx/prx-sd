//! B0-L2M memory layer: the named tests of design
//! `P000-B0-default-protection-design.md` (revision 6.1), section 10.2, row
//! B0-L2M (with the revision 2, 4, 5, 6 and 6.1 additions), claim KC-5, and
//! the A6 SIGIO path (B0-L4 audit addition).
//!
//! Root only (BPF LSM, ptrace, mounts, keyrings), so every test is ignored and
//! runs in the rootful lane, like `b0_taint.rs`:
//!
//! ```text
//! cargo test -p prx-sd-realtime --features ebpf --test b0_memory -- --ignored --test-threads=1
//! ```
//!
//! **Expected tier.** `PRXSD_TEST_EXPECT_TIER=1|2` makes every harness
//! assert the tier it got (tests forced to tier 2 expect 2), so a lane that
//! should run tier 1 cannot pass its tier 1 assertions vacuously (audit S-8).
//!
//! **Scope and watchdog.** Every test runs in its own cgroup scope (design
//! 1.10, audit M1) and holds a [`Watchdog`]: after [`WATCHDOG_BOUND`] it kills
//! the process group of every helper the test started and ends the test
//! process, so a hang is a bounded failure. The pattern follows the root-test
//! support of the fanotify lanes (`DedicatedFs`, `Watchdog`); the mounts a
//! test makes are its own (a tmpfs on a fresh directory, a bind over a
//! directory it created), never the container's or the host's.
//!
//! **Library trust.** H-1 marks a trusted process that maps an untrusted
//! library. A container's overlay root is not trust-eligible, so a test scope
//! starts with `MCFG_SCOPE_NO_MAP_HIJACK` set. The H-1 tests clear it after
//! trusting the libraries their tools map; where those libraries are not on a
//! trust-eligible filesystem (the container lane) they print why and return.
//! They run in the VM lane, whose root is ext4.
//!
//! Inert only: copies of `sleep`, `true` and of this test binary, copies of
//! system shared libraries loaded without running foreign code, a pseudo
//! terminal the helper opens itself, a junk module image and a two-instruction
//! socket filter that the kernel never accepts while governed, and Unix
//! sockets the test binds. The ptrace, `process_vm_*`, `/proc/<pid>/mem`,
//! signal and SIGIO probes target helper processes of this test only.
//! Nothing is downloaded or run that is not built here.

#![cfg(all(target_os = "linux", feature = "ebpf"))]
#![allow(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::too_many_lines,
    clippy::missing_const_for_fn,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::many_single_char_names,
    clippy::similar_names,
    // Every test holds its harness `H` (programs, pins, test scope) to its end on purpose.
    clippy::significant_drop_tightening
)]

use std::collections::HashSet;
use std::ffi::CString;
use std::fs;
use std::io::{BufRead as _, BufReader, Write as _};
use std::os::fd::AsFd as _;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixListener;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use prx_sd_realtime::cgroup::{CgroupLayout, DEFAULT_CGROUP_ROOT, PlacementMode, TreePlacer};
use prx_sd_realtime::ebpf::probe;
use prx_sd_realtime::ebpf::{MemService, MemServiceConfig, TaintMaps, TaintOptions, TaintRuntime, TaintService};
use prx_sd_realtime::memory::{
    self, CompiledNames, ContentTrust, D_A4, D_TTY, MCFG_REFUSE_UNTRUSTED_MAP, MCFG_SCOPE_NO_MAP_HIJACK,
    MCNT_FOWN_FULL, MCNT_NONGOV_WX, MCNT_REFUSED, MEV_HIJACK, MEV_MEMEXEC, MemEvent, MemScanSink, MemTrigger, PP_AGENT,
    PP_SECPROC, SC_CMDSRV_DIR, SC_CRED_AGENT, SC_PRIV_CONTROL, SC_SET_PERSIST, ScanRequest, ScanVerdict, Tiocsti,
};
use prx_sd_realtime::selfprot::SPC_SELF_REFUSALS;
use prx_sd_realtime::taint::{
    self, ObjKey, PT_HIJACKED, PT_NETREAD, PT_PENDING_HASH, PT_UNTRUSTED, ProcTrust, TRUST_ANY_UID, Tier, TierDecision,
    TrustClass,
};
use sha2::Digest as _;

static SERIAL: parking_lot::Mutex<()> = parking_lot::const_mutex(());
static SEQ: AtomicU32 = AtomicU32::new(0);

const WAIT: Duration = Duration::from_secs(5);
const EPERM: i32 = 1;
const EACCES: i32 = 13;
// Not in the libc crate's Linux constants.
const F_SETSIG: libc::c_int = memory::F_SETSIG as libc::c_int;
const F_SETOWN_EX: libc::c_int = memory::F_SETOWN_EX as libc::c_int;
const F_OWNER_TID: libc::c_int = 0;
const F_OWNER_PID: libc::c_int = 1;
const FIOSETOWN: libc::Ioctl = memory::FIOSETOWN as libc::Ioctl;
/// The uid of the runtime directories the tests create under `/run/user`.
const RUNTIME_UID: u32 = 4242;

// ── Helper process (a copy of this test binary) ─────────────────────────────

/// Entry point of the helper. Does nothing unless `PRXSD_MEM_HELPER` is set,
/// which only the tests below do when they run this binary again. The helper
/// runs the operations in `PRXSD_MEM_OPS` in order and prints one line per
/// operation, `R <op> <errno>` (0: it succeeded).
#[test]
#[ignore = "helper entry point; started by the tests themselves"]
fn helper_entry() {
    if std::env::var("PRXSD_MEM_HELPER").is_err() {
        return;
    }
    let ops: Vec<String> = std::env::var("PRXSD_MEM_OPS")
        .unwrap_or_default()
        .split('\u{1f}')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    for op in &ops {
        let f: Vec<&str> = op.split(',').collect();
        let e = run_op(&f);
        say(&format!("R {} {e}", f[0]));
    }
    loop {
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn say(line: &str) {
    println!("{line}");
    std::io::stdout().flush().unwrap();
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn rc(r: libc::c_long) -> i32 {
    if r < 0 { errno() } else { 0 }
}

fn rci(r: libc::c_int) -> i32 {
    if r < 0 { errno() } else { 0 }
}

fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

fn num<T: std::str::FromStr>(s: &str) -> T
where
    T::Err: std::fmt::Debug,
{
    s.parse().unwrap()
}

static TARGET_WORD: AtomicU32 = AtomicU32::new(0x5a5a_5a5a);

/// One helper operation; returns the errno (0 on success).
fn run_op(f: &[&str]) -> i32 {
    // SAFETY: plain system calls with integer arguments or pointers to locals
    // and NUL-terminated strings that outlive each call.
    unsafe {
        match f[0] {
            // Prints the pid, an address in this process and an open descriptor, then waits.
            "target" => {
                let fd = libc::open(c("/dev/null").as_ptr(), libc::O_RDONLY);
                say(&format!(
                    "TARGET {} {:x} {fd}",
                    std::process::id(),
                    std::ptr::addr_of!(TARGET_WORD) as usize
                ));
                0
            }
            // Prints READY and waits for a line on stdin (the test changes the process first).
            "wait" => {
                say("READY");
                let mut line = String::new();
                let _ = std::io::stdin().read_line(&mut line);
                0
            }
            // F_SETSIG on an inherited descriptor.
            "setsig" => rci(libc::fcntl(num(f[1]), F_SETSIG, num::<i32>(f[2]))),
            "sigioself" => sigio_self(num(f[1])),
            "comm" => rci(libc::prctl(libc::PR_SET_NAME, c(f[1]).as_ptr())),
            "attach" => {
                let pid: libc::pid_t = num(f[1]);
                let r = libc::ptrace(libc::PTRACE_ATTACH, pid, 0, 0);
                if r < 0 {
                    return errno();
                }
                let mut st = 0;
                libc::waitpid(pid, &raw mut st, libc::__WALL);
                libc::ptrace(libc::PTRACE_DETACH, pid, 0, 0);
                0
            }
            "vmread" | "vmwrite" => {
                let pid: libc::pid_t = num(f[1]);
                let addr = usize::from_str_radix(f[2], 16).unwrap();
                let mut word = 0u32;
                let local = libc::iovec {
                    iov_base: (&raw mut word).cast(),
                    iov_len: 4,
                };
                let remote = libc::iovec {
                    iov_base: addr as *mut libc::c_void,
                    iov_len: 4,
                };
                let r = if f[0] == "vmread" {
                    libc::process_vm_readv(pid, &raw const local, 1, &raw const remote, 1, 0)
                } else {
                    libc::process_vm_writev(pid, &raw const local, 1, &raw const remote, 1, 0)
                };
                rc(r as libc::c_long)
            }
            "memread" | "memwrite" => {
                let path = format!("/proc/{}/mem", f[1]);
                let addr = i64::from_str_radix(f[2], 16).unwrap();
                let flags = if f[0] == "memread" {
                    libc::O_RDONLY
                } else {
                    libc::O_RDWR
                };
                let fd = libc::open(c(&path).as_ptr(), flags);
                if fd < 0 {
                    return errno();
                }
                let mut word = 0u32;
                let r = if f[0] == "memread" {
                    libc::pread(fd, (&raw mut word).cast(), 4, addr)
                } else {
                    libc::pwrite(fd, (&raw const word).cast(), 4, addr)
                };
                let e = if r < 0 { errno() } else { 0 };
                libc::close(fd);
                e
            }
            "getfd" => {
                let pid: libc::pid_t = num(f[1]);
                let target: libc::c_int = num(f[2]);
                let pidfd = libc::syscall(libc::SYS_pidfd_open, pid, 0);
                if pidfd < 0 {
                    return errno();
                }
                let r = libc::syscall(libc::SYS_pidfd_getfd, pidfd, target, 0);
                let e = rc(r);
                if r >= 0 {
                    libc::close(r as i32);
                }
                libc::close(pidfd as i32);
                e
            }
            "kill" => rci(libc::kill(num(f[1]), num(f[2]))),
            "open" => {
                let fd = libc::open(c(f[1]).as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
                if fd < 0 {
                    return errno();
                }
                libc::close(fd);
                0
            }
            // Opens for writing and keeps the descriptor (G2 writers).
            "openw" => {
                let fd = libc::open(c(f[1]).as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                if fd < 0 { errno() } else { 0 }
            }
            "create" => {
                let fd = libc::open(
                    c(f[1]).as_ptr(),
                    libc::O_WRONLY | libc::O_CREAT | libc::O_CLOEXEC,
                    0o644,
                );
                if fd < 0 {
                    return errno();
                }
                libc::close(fd);
                0
            }
            "mkdir" => rci(libc::mkdir(c(f[1]).as_ptr(), 0o755)),
            "rename" => rci(libc::rename(c(f[1]).as_ptr(), c(f[2]).as_ptr())),
            "symlink" => rci(libc::symlink(c(f[1]).as_ptr(), c(f[2]).as_ptr())),
            "link" => rci(libc::link(c(f[1]).as_ptr(), c(f[2]).as_ptr())),
            "bindmount" => {
                let r = libc::mount(
                    c(f[1]).as_ptr(),
                    c(f[2]).as_ptr(),
                    std::ptr::null(),
                    libc::MS_BIND,
                    std::ptr::null(),
                );
                if r < 0 {
                    return errno();
                }
                libc::umount2(c(f[2]).as_ptr(), libc::MNT_DETACH);
                0
            }
            "finit" => {
                let fd = libc::open(c(f[1]).as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
                let r = libc::syscall(libc::SYS_finit_module, fd, c("").as_ptr(), 0);
                let e = rc(r);
                libc::close(fd);
                e
            }
            "bpfload" => bpf_prog_load(),
            "uffd" => {
                let r = libc::syscall(libc::SYS_userfaultfd, libc::O_CLOEXEC);
                let e = rc(r);
                if r >= 0 {
                    libc::close(r as i32);
                }
                e
            }
            "ioperm" => ioperm(),
            "connect" => {
                let s = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
                let (addr, len) = unix_addr(f[1]);
                let r = libc::connect(s, (&raw const addr).cast(), len);
                let e = if r < 0 { errno() } else { 0 };
                libc::close(s);
                e
            }
            // Binds and listens; keeps the socket open.
            "listen" => {
                let s = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
                let (addr, len) = unix_addr(f[1]);
                if libc::bind(s, (&raw const addr).cast(), len) < 0 {
                    return errno();
                }
                rci(libc::listen(s, 8))
            }
            // A command server inside its own tree: spawn a trusted ID_CMDSRV child
            // (which inherits this governed tree's id), listen on f[2], connect from
            // this process (same tree -> allowed), and keep the child alive until stdin
            // closes if f[3] == "hold".
            "selfserve_child" => {
                let mut child = Command::new(f[1])
                    .args([
                        "--exact",
                        "helper_entry",
                        "--ignored",
                        "--nocapture",
                        "--test-threads=1",
                    ])
                    .env("PRXSD_MEM_HELPER", "1")
                    .env("PRXSD_MEM_OPS", format!("listen,{}", f[2]))
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap();
                let mut out = BufReader::new(child.stdout.take().unwrap());
                let mut line = String::new();
                let mut ready = false;
                while out.read_line(&mut line).unwrap_or(0) > 0 {
                    if line.contains("R listen 0") {
                        ready = true;
                        break;
                    }
                    line.clear();
                }
                let rc = if ready { run_op(&["connect", f[2]]) } else { -1 };
                if f.get(3).copied() == Some("hold") {
                    println!("R selfserve_child {rc}");
                    let _ = std::io::stdout().flush();
                    let mut wait_line = String::new();
                    let _ = std::io::stdin().read_line(&mut wait_line);
                }
                let _ = child.kill();
                let _ = child.wait();
                rc
            }
            "tiocsti" => {
                let m = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
                if m < 0 || libc::grantpt(m) < 0 || libc::unlockpt(m) < 0 {
                    return errno();
                }
                let mut name = [0 as libc::c_char; 128];
                libc::ptsname_r(m, name.as_mut_ptr(), name.len());
                let s = libc::open(name.as_ptr(), libc::O_RDWR | libc::O_NOCTTY);
                if s < 0 {
                    return errno();
                }
                let ch: libc::c_char = b'x' as libc::c_char;
                let r = libc::ioctl(s, libc::TIOCSTI, &raw const ch);
                let e = if r < 0 { errno() } else { 0 };
                libc::close(s);
                libc::close(m);
                e
            }
            "keyread" => {
                let id: i64 = num(f[1]);
                let mut buf = [0u8; 64];
                rc(libc::syscall(libc::SYS_keyctl, 11, id, buf.as_mut_ptr(), buf.len()))
            }
            // A key this process (its tree) adds, then reads.
            "keyown" => {
                // Join a fresh session keyring owned by this tree before adding a key,
                // so add_key does not write to the parent test process's session keyring.
                if libc::syscall(libc::SYS_keyctl, 1, std::ptr::null::<libc::c_char>()) < 0 {
                    return errno();
                }
                let id = libc::syscall(
                    libc::SYS_add_key,
                    c("user").as_ptr(),
                    c("prxsdt-own").as_ptr(),
                    b"x".as_ptr(),
                    1usize,
                    -3i32,
                );
                if id < 0 {
                    return errno();
                }
                run_op(&["keyread", &id.to_string()])
            }
            "wx" => wx_once(),
            "wxn" => {
                let n: u32 = num(f[1]);
                (0..n).map(|_| wx_once()).find(|e| *e != 0).unwrap_or(0)
            }
            // Maps a file PROT_READ | PROT_EXEC and keeps the mapping.
            "mapx" => {
                let fd = libc::open(c(f[1]).as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
                if fd < 0 {
                    return errno();
                }
                let p = libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_EXEC,
                    libc::MAP_PRIVATE,
                    fd,
                    0,
                );
                let e = if p == libc::MAP_FAILED { errno() } else { 0 };
                libc::close(fd);
                e
            }
            "dlopen" => {
                let h = libc::dlopen(c(f[1]).as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
                i32::from(h.is_null())
            }
            // Writes a copy of <src> into a memfd, reopens it read-only (no writer left, S20) and execs it.
            "memfdexec" => {
                let bytes = fs::read(f[1]).unwrap();
                let fd = libc::memfd_create(c("prxsdt").as_ptr(), 0);
                libc::write(fd, bytes.as_ptr().cast(), bytes.len());
                let ro = libc::open(c(&format!("/proc/self/fd/{fd}")).as_ptr(), libc::O_RDONLY);
                libc::close(fd);
                fexec(ro, &f[1..])
            }
            "delexec" => {
                fs::copy(f[1], f[2]).unwrap();
                fs::set_permissions(f[2], fs::Permissions::from_mode(0o755)).unwrap();
                let fd = libc::open(c(f[2]).as_ptr(), libc::O_RDONLY);
                fs::remove_file(f[2]).unwrap();
                fexec(fd, &f[1..])
            }
            // Owns a pipe's read end as `F_SETOWN` = <pid> with `F_SETSIG` = <sig> and O_ASYNC, then writes.
            "sigio" => sigio(num(f[1]), num(f[2]), f.get(3).copied()),
            "fownflood" => fown_flood(num(f[1]), num(f[2])),
            // Lowers another process's CPU limit to one second (the kernel would then send SIGXCPU and SIGKILL).
            "prlimitcpu" => {
                let lim = libc::rlimit64 {
                    rlim_cur: 1,
                    rlim_max: 1,
                };
                rci(libc::prlimit64(
                    num(f[1]),
                    libc::RLIMIT_CPU,
                    &raw const lim,
                    std::ptr::null_mut(),
                ))
            }
            "setnice" => rci(libc::setpriority(libc::PRIO_PROCESS, num(f[1]), 19)),
            // A CPU-wide cycle counter on CPU 0 (no task), kernel included.
            "perfcpu" => {
                let mut attr = [0u8; 128];
                attr[4..8].copy_from_slice(&128u32.to_ne_bytes()); // size; type 0 = PERF_TYPE_HARDWARE, config 0 = cycles
                let r = libc::syscall(libc::SYS_perf_event_open, attr.as_ptr(), -1, 0, -1, 0);
                let e = rc(r);
                if r >= 0 {
                    libc::close(r as i32);
                }
                e
            }
            // Runs <ld.so> on a memfd holding a copy of <src>: `ld.so /proc/self/fd/N <args>`.
            "ldsomemfd" => {
                let bytes = fs::read(f[2]).unwrap();
                let fd = libc::memfd_create(c("prxsdt-ld").as_ptr(), 0);
                libc::write(fd, bytes.as_ptr().cast(), bytes.len());
                let operand = format!("/proc/self/fd/{fd}");
                let mut args = vec![f[1], operand.as_str()];
                args.extend_from_slice(&f[3..]);
                let ld = libc::open(c(f[1]).as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
                fexec(ld, &args)
            }
            // A copy of <sh> in a memfd running `sh -c 'exec <prog> <arg>'`: memory-only code that execs a file.
            "memfdsh" => {
                let script = format!("exec {} {}", f[2], f[3]);
                let bytes = fs::read(f[1]).unwrap();
                let fd = libc::memfd_create(c("prxsdt-sh").as_ptr(), 0);
                libc::write(fd, bytes.as_ptr().cast(), bytes.len());
                let ro = libc::open(c(&format!("/proc/self/fd/{fd}")).as_ptr(), libc::O_RDONLY);
                libc::close(fd);
                fexec(ro, &["sh", "-c", &script])
            }
            // Opens <path>, unlinks it, then maps it executable (MF-7: a deleted file is not memory-only).
            "mapxdel" => {
                let fd = libc::open(c(f[1]).as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
                if fd < 0 {
                    return errno();
                }
                fs::remove_file(f[1]).unwrap();
                let p = libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_EXEC,
                    libc::MAP_PRIVATE,
                    fd,
                    0,
                );
                let e = if p == libc::MAP_FAILED { errno() } else { 0 };
                libc::close(fd);
                e
            }
            "uinput" => {
                let fd = libc::open(c("/dev/uinput").as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC);
                if fd < 0 {
                    return errno();
                }
                libc::close(fd);
                0
            }
            other => panic!("unknown op {other}"),
        }
    }
}

/// `sigio,<owner pid>,<sig>[,ex|ioctl]`: arms SIGIO on a pipe with the owner
/// set by `F_SETOWN` (or `F_SETOWN_EX`, or the `FIOSETOWN` ioctl), then
/// triggers it. The result is the first refused step's errno, or 0 when every
/// step, the trigger included, succeeded (the delivery check refuses silently:
/// the test looks at the target and the refusal counter).
fn sigio(owner: i32, sig: i32, how: Option<&str>) -> i32 {
    let mut p = [0; 2];
    // SAFETY: plain system calls on a pipe this function creates; pointers to locals.
    unsafe {
        if libc::pipe(p.as_mut_ptr()) < 0 {
            return errno();
        }
        let r = match how {
            Some("tid") => {
                let ex: [libc::c_int; 2] = [F_OWNER_TID, owner];
                libc::fcntl(p[0], F_SETOWN_EX, ex.as_ptr())
            }
            Some("ex") => {
                let ex: [libc::c_int; 2] = [F_OWNER_PID, owner];
                libc::fcntl(p[0], F_SETOWN_EX, ex.as_ptr())
            }
            Some("ioctl") => libc::ioctl(p[0], FIOSETOWN, &raw const owner),
            _ => libc::fcntl(p[0], libc::F_SETOWN, owner),
        };
        if r < 0 {
            return errno();
        }
        if libc::fcntl(p[0], F_SETSIG, sig) < 0 {
            return errno();
        }
        let fl = libc::fcntl(p[0], libc::F_GETFL);
        if libc::fcntl(p[0], libc::F_SETFL, fl | libc::O_ASYNC | libc::O_NONBLOCK) < 0 {
            return errno();
        }
        if libc::write(p[1], b"x".as_ptr().cast(), 1) < 0 {
            return errno();
        }
    }
    0
}

/// `fownflood,<n>,<target>`: arms up to `n` descriptors with this process
/// as signal owner and keeps them, then (once one was refused: the record map
/// is full) tries `sigio,<target>,SIGKILL`. Returns the last step's errno, or
/// `ENOSPC` when all `n` were armed without a refusal.
fn fown_flood(n: u32, target: i32) -> i32 {
    // SAFETY: setrlimit, open and fcntl on descriptors this function creates and keeps.
    unsafe {
        let lim = libc::rlimit {
            rlim_cur: libc::rlim_t::from(n) + 1024,
            rlim_max: libc::rlim_t::from(n) + 1024,
        };
        if libc::setrlimit(libc::RLIMIT_NOFILE, &raw const lim) < 0 {
            return errno();
        }
        let me = std::process::id() as libc::c_int;
        for _ in 0..n {
            let fd = libc::open(c("/dev/null").as_ptr(), libc::O_RDONLY);
            if fd < 0 {
                return errno();
            }
            if libc::fcntl(fd, libc::F_SETOWN, me) < 0 {
                say(&format!("FLOOD refused {}", errno()));
                return sigio(target, libc::SIGKILL, None);
            }
        }
    }
    libc::ENOSPC
}

/// SIGIO to the own process (own tree): blocks `sig`, arms a pipe with this
/// process as owner, triggers it and waits up to 1 s for the signal. 0 when it
/// arrived.
fn sigio_self(sig: i32) -> i32 {
    // SAFETY: signal-mask and pipe system calls on locals of this function.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut set);
        libc::sigaddset(&raw mut set, sig);
        libc::pthread_sigmask(libc::SIG_BLOCK, &raw const set, std::ptr::null_mut());
        // Target the calling thread (tid) so libtest's unblocked main thread
        // does not swallow and ignore a process-directed SIGWINCH.
        let tid = libc::syscall(libc::SYS_gettid) as i32;
        let e = sigio(tid, sig, Some("tid"));
        if e != 0 {
            return e;
        }
        let ts = libc::timespec { tv_sec: 1, tv_nsec: 0 };
        let r = libc::sigtimedwait(&raw const set, std::ptr::null_mut(), &raw const ts);
        if r == sig { 0 } else { errno() }
    }
}

/// Execs `fd` with `args` (argv[0] = args[0]); returns only on failure.
unsafe fn fexec(fd: libc::c_int, args: &[&str]) -> i32 {
    let cs: Vec<CString> = args.iter().map(|a| c(a)).collect();
    let mut argv: Vec<*const libc::c_char> = cs.iter().map(|s| s.as_ptr()).collect();
    argv.push(std::ptr::null());
    let envp: [*const libc::c_char; 1] = [std::ptr::null()];
    // SAFETY: a valid descriptor and NULL-terminated arrays that outlive the call.
    unsafe { libc::fexecve(fd, argv.as_ptr(), envp.as_ptr()) };
    errno()
}

/// Anonymous RW memory made executable (L1-7 W→X).
fn wx_once() -> i32 {
    // SAFETY: an anonymous private mapping of one page, written and reprotected; never executed.
    unsafe {
        let p = libc::mmap(
            std::ptr::null_mut(),
            4096,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        );
        if p == libc::MAP_FAILED {
            return errno();
        }
        *p.cast::<u8>() = 0xc3;
        rci(libc::mprotect(p, 4096, libc::PROT_READ | libc::PROT_EXEC))
    }
}

/// `BPF_PROG_LOAD` of a socket filter `r0 = 0; exit` (A5).
fn bpf_prog_load() -> i32 {
    let insns: [u64; 2] = [u64::from_le_bytes([0xb7, 0, 0, 0, 0, 0, 0, 0]), 0x95];
    let license = c("GPL");
    let mut attr = [0u8; 128];
    attr[0..4].copy_from_slice(&1u32.to_ne_bytes()); // BPF_PROG_TYPE_SOCKET_FILTER
    attr[4..8].copy_from_slice(&2u32.to_ne_bytes());
    attr[8..16].copy_from_slice(&(insns.as_ptr() as u64).to_ne_bytes());
    attr[16..24].copy_from_slice(&(license.as_ptr() as u64).to_ne_bytes());
    // SAFETY: a zeroed bpf_attr with valid pointers that outlive the call.
    let r = unsafe { libc::syscall(libc::SYS_bpf, 5, attr.as_ptr(), attr.len()) };
    let e = rc(r);
    if r >= 0 {
        // SAFETY: the descriptor the call returned.
        unsafe { libc::close(r as i32) };
    }
    e
}

#[cfg(target_arch = "x86_64")]
fn ioperm() -> i32 {
    // SAFETY: requests access to one I/O port and gives it back; no port is touched.
    unsafe {
        let r = libc::ioperm(0x80, 1, 1);
        if r == 0 {
            libc::ioperm(0x80, 1, 0);
        }
        rci(r)
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn ioperm() -> i32 {
    libc::ENOSYS
}

/// A `sockaddr_un` for a path, or for an abstract name written `@name`.
fn unix_addr(name: &str) -> (libc::sockaddr_un, libc::socklen_t) {
    // SAFETY: sockaddr_un is plain data; all zeroes is valid.
    let mut a: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    a.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let (bytes, abstract_) = name
        .strip_prefix('@')
        .map_or((name.as_bytes(), false), |n| (n.as_bytes(), true));
    let off = usize::from(abstract_);
    for (i, b) in bytes.iter().enumerate() {
        a.sun_path[i + off] = *b as libc::c_char;
    }
    let len = std::mem::size_of::<libc::sa_family_t>() + off + bytes.len() + usize::from(!abstract_);
    (a, len as libc::socklen_t)
}

// ── Watchdog (the root-test support pattern) ────────────────────────────────

/// The longest one test may run.
const WATCHDOG_BOUND: Duration = Duration::from_secs(60);

/// The bound in force: an hour while `PRX_SD_BPF_SWEEP` loads every
/// program of a refused object alone (the sweep of a failed load), or while
/// `PRX_SD_BPF_SMOKE` marks the load smoke (a load that leaves refused
/// programs out loads the object once per refused program).
fn watchdog_bound() -> Duration {
    if std::env::var_os("PRX_SD_BPF_SWEEP").is_some() || std::env::var_os("PRX_SD_BPF_SMOKE").is_some() {
        Duration::from_secs(3600)
    } else {
        WATCHDOG_BOUND
    }
}

/// Process groups of the helpers (the group id is the helper's pid), as a
/// lock-free ring; a slot holds the group id, 0 when empty.
const GROUP_SLOTS: usize = 256;
static GROUPS: [AtomicU32; GROUP_SLOTS] = [const { AtomicU32::new(0) }; GROUP_SLOTS];
static NEXT_GROUP: AtomicUsize = AtomicUsize::new(0);

/// Spawns `cmd` as the leader of a fresh process group and records the group.
fn spawn_grouped(cmd: &mut Command) -> Child {
    let child = cmd.process_group(0).spawn().unwrap();
    let slot = NEXT_GROUP.fetch_add(1, Ordering::Relaxed) % GROUP_SLOTS;
    GROUPS[slot].store(child.id(), Ordering::SeqCst);
    child
}

/// Kills every recorded helper group and ends the test process when the test
/// overruns [`watchdog_bound()`]; dropping it disarms it.
struct Watchdog {
    cancel: Option<mpsc::Sender<()>>,
}

impl Watchdog {
    fn arm() -> Self {
        let (tx, rx) = mpsc::channel::<()>();
        std::thread::spawn(move || {
            if rx.recv_timeout(watchdog_bound()) == Err(mpsc::RecvTimeoutError::Timeout) {
                for g in &GROUPS {
                    let pgid = g.load(Ordering::SeqCst);
                    if pgid != 0 {
                        // SAFETY: SIGKILL to a process group this test created.
                        unsafe { libc::kill(-(pgid as libc::pid_t), libc::SIGKILL) };
                    }
                }
                eprintln!(
                    "watchdog: the test ran past {:?}; ending the test process",
                    watchdog_bound()
                );
                std::process::exit(101);
            }
        });
        Self { cancel: Some(tx) }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        if let Some(tx) = self.cancel.take() {
            let _ = tx.send(());
        }
    }
}

// ── Scope and harness ───────────────────────────────────────────────────────

fn which_opt(name: &str) -> Option<PathBuf> {
    ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
        .iter()
        .map(|dir| Path::new(dir).join(name))
        .find(|p| p.exists())
        .map(|p| fs::canonicalize(p).unwrap())
}

fn which(name: &str) -> PathBuf {
    which_opt(name).unwrap_or_else(|| panic!("{name} not found"))
}

fn base_dir() -> PathBuf {
    std::env::var_os("PRXSD_TEST_DIR").map_or_else(std::env::temp_dir, PathBuf::from)
}

fn assert_host_pidns() {
    let status = fs::read_to_string("/proc/self/status").unwrap();
    let nspid = status
        .lines()
        .find_map(|l| l.strip_prefix("NSpid:"))
        .map_or(1, |v| v.split_whitespace().count());
    assert_eq!(nspid, 1, "run in the host pid namespace (--pid=host)");
}

fn remove_cgroup_tree(dir: &Path) {
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                remove_cgroup_tree(&e.path());
            }
        }
    }
    for _ in 0..50 {
        if fs::remove_dir(dir).is_ok() || !dir.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn proc_cgroup(pid: u32) -> String {
    prx_sd_realtime::cgroup::parse_proc_cgroup(&fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap()).unwrap()
}

/// In a container the root cgroup must be emptied before children get controllers.
fn prepare_cgroup_root() {
    let root = Path::new(DEFAULT_CGROUP_ROOT);
    let procs = fs::read_to_string(root.join("cgroup.procs")).unwrap_or_default();
    let in_container = Path::new("/run/.containerenv").exists() || Path::new("/.dockerenv").exists();
    if procs.trim().is_empty() || !in_container {
        return;
    }
    let init = root.join("prxsd-test-init");
    let _ = fs::create_dir(&init);
    for pid in procs.split_whitespace() {
        let _ = fs::write(init.join("cgroup.procs"), pid);
    }
}

/// The test scope (design 1.10, audit M1), as in `b0_taint.rs`.
struct Scope {
    dir: PathBuf,
    home: String,
}

impl Scope {
    fn new() -> Self {
        assert_host_pidns();
        prepare_cgroup_root();
        let name = format!(
            "prxsd-b0m-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let dir = Path::new(DEFAULT_CGROUP_ROOT).join(name);
        fs::create_dir_all(dir.join("runner")).unwrap();
        let home = proc_cgroup(std::process::id());
        fs::write(dir.join("runner/cgroup.procs"), std::process::id().to_string()).unwrap();
        Self { dir, home }
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        let home = Path::new(DEFAULT_CGROUP_ROOT).join(self.home.trim_start_matches('/'));
        let _ = fs::write(home.join("cgroup.procs"), std::process::id().to_string());
        let _ = fs::write(self.dir.join("cgroup.kill"), "1");
        std::thread::sleep(Duration::from_millis(100));
        remove_cgroup_tree(&self.dir);
    }
}

fn decision(force_tier2: bool) -> TierDecision {
    let report = probe::run_probes();
    let disable = force_tier2 || std::env::var("PRXSD_TEST_DISABLE_FMOD_RET").is_ok_and(|v| v == "1");
    let mut d = taint::decide_tier(&report, disable);
    if force_tier2 && d.tier == Tier::Tier1 {
        d.tier = Tier::Tier2;
        d.refusal = None;
    }
    d
}

struct Helper {
    child: Child,
    stdin: ChildStdin,
    lines: mpsc::Receiver<String>,
}

impl Helper {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    /// The first output line starting with `prefix`, without it.
    fn expect(&self, prefix: &str) -> String {
        const LIBTEST_LEAD: &str = "test helper_entry ... ";
        let deadline = Instant::now() + WAIT;
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            match self.lines.recv_timeout(left) {
                Ok(l) => {
                    let l = l.strip_prefix(LIBTEST_LEAD).unwrap_or(&l);
                    if let Some(rest) = l.strip_prefix(prefix) {
                        return rest.trim().to_owned();
                    }
                }
                Err(_) => break,
            }
        }
        panic!("helper {} never printed {prefix}", self.child.id());
    }

    /// The errno of operation `op` (`R <op> <errno>`).
    fn result(&self, op: &str) -> i32 {
        num(&self.expect(&format!("R {op} ")))
    }

    /// The `target` line: pid, address of a word (hex) and an open descriptor.
    fn target(&self) -> (u32, String, i32) {
        let t = self.expect("TARGET ");
        let f: Vec<&str> = t.split_whitespace().collect();
        (num(f[0]), f[1].to_owned(), num(f[2]))
    }

    fn go(&mut self) {
        self.stdin.write_all(b"GO\n").unwrap();
        self.stdin.flush().unwrap();
    }

    fn alive(&self) -> bool {
        fs::read_to_string(format!("/proc/{}/stat", self.pid()))
            .ok()
            .and_then(|s| s.rsplit_once(')').map(|(_, r)| !r.trim_start().starts_with('Z')))
            .unwrap_or(false)
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Scan requests and the content-hash trust, as the tests drive them.
#[derive(Default)]
struct TestSink {
    scans: parking_lot::Mutex<Vec<ScanRequest>>,
}

impl MemScanSink for TestSink {
    fn scan(&self, req: &ScanRequest) -> ScanVerdict {
        self.scans.lock().push(*req);
        ScanVerdict::default()
    }
}

#[derive(Default)]
struct TestTrust {
    sha: parking_lot::Mutex<HashSet<[u8; 32]>>,
}

impl ContentTrust for TestTrust {
    fn trusted_sha256(&self, sha256: &[u8; 32]) -> bool {
        self.sha.lock().contains(sha256)
    }
}

/// The memory service and the taint service linked to it.
struct Services {
    mem: MemService,
    _taint: TaintService,
    audit: mpsc::Receiver<MemEvent>,
    sink: Arc<TestSink>,
    trust: Arc<TestTrust>,
}

impl Services {
    fn audit_until(&self, pred: impl Fn(&MemEvent) -> bool) -> Option<MemEvent> {
        let deadline = Instant::now() + WAIT;
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            if let Ok(ev) = self.audit.recv_timeout(left)
                && pred(&ev)
            {
                return Some(ev);
            }
        }
        None
    }

    fn scans_of(&self, tgid: u32) -> Vec<ScanRequest> {
        self.sink
            .scans
            .lock()
            .iter()
            .filter(|r| r.tgid == tgid)
            .copied()
            .collect()
    }
}

impl Drop for Services {
    fn drop(&mut self) {
        self.mem.stop();
    }
}

struct H {
    rt: TaintRuntime,
    maps: TaintMaps,
    dir: tempfile::TempDir,
    decision: TierDecision,
    sleep: PathBuf,
    _scope: Scope,
    _watchdog: Watchdog,
    _serial: parking_lot::MutexGuard<'static, ()>,
}

impl H {
    fn new() -> Self {
        Self::with_tier(false)
    }

    fn tier2() -> Self {
        Self::with_tier(true)
    }

    fn with_tier(force_tier2: bool) -> Self {
        let serial = SERIAL.lock();
        let watchdog = Watchdog::arm();
        let scope = Scope::new();
        let decision = decision(force_tier2);
        assert_ne!(decision.tier, Tier::Off, "B0 is off on this kernel: {decision:?}");
        if let Ok(want) = std::env::var("PRXSD_TEST_EXPECT_TIER") {
            let want = if force_tier2 {
                Tier::Tier2
            } else if want == "1" {
                Tier::Tier1
            } else {
                Tier::Tier2
            };
            assert_eq!(decision.tier, want, "the lane expects {want:?}: {decision:?}");
        }
        let mut opts = TaintOptions::from_decision(&decision);
        opts.pin_dir = PathBuf::from(format!(
            "/sys/fs/bpf/prx-sd-test-{}-{}/v{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed),
            prx_sd_realtime::ebpf::loader::LAYOUT_VERSION
        ));
        opts.scope_cgroup = Some(scope.dir.clone());
        let rt = TaintRuntime::start(&opts).expect("taint programs load (root and BTF needed)");
        let maps = rt.maps().clone();
        let dir = tempfile::Builder::new()
            .prefix("b0-l2m-")
            .tempdir_in(base_dir())
            .unwrap();
        let bin = dir.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        let sleep = bin.join("sleep");
        fs::copy(which("sleep"), &sleep).unwrap();
        fs::set_permissions(&sleep, fs::Permissions::from_mode(0o755)).unwrap();
        let h = Self {
            rt,
            maps,
            dir,
            decision,
            sleep,
            _scope: scope,
            _watchdog: watchdog,
            _serial: serial,
        };
        h.trust(&h.sleep, 0);
        h.trust(&Self::exe(), 0);
        assert_ne!(
            h.maps.mem_cfg().unwrap().flags & MCFG_SCOPE_NO_MAP_HIJACK,
            0,
            "a scoped start sets the library-trust switch"
        );
        h
    }

    fn tier1(&self) -> bool {
        self.decision.tier == Tier::Tier1
    }

    fn exe() -> PathBuf {
        std::env::current_exe().unwrap()
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn try_trust(&self, path: &Path, bits: u32) -> Option<ObjKey> {
        let f = fs::File::open(path).ok()?;
        let snap = self.maps.write_snapshot(&f).ok()?;
        self.maps
            .trust_file(&f, &snap, TrustClass::PackageVerified, bits, TRUST_ANY_UID)
            .ok()
    }

    fn trust(&self, path: &Path, bits: u32) -> ObjKey {
        self.try_trust(path, bits)
            .unwrap_or_else(|| panic!("trust {}", path.display()))
    }

    fn key_of(&self, path: &Path) -> ObjKey {
        self.maps.object_key(&fs::File::open(path).unwrap()).unwrap().unwrap()
    }

    /// A copy of this test binary, trusted with identity `bits`, or untrusted with `None`.
    fn helper_exe(&self, name: &str, bits: Option<u32>) -> PathBuf {
        let p = self.path(name);
        if !p.exists() {
            fs::copy(Self::exe(), &p).unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        if let Some(b) = bits {
            self.trust(&p, b);
        }
        p
    }

    /// Runs `exe` (a copy of this binary) with the operations `ops`.
    fn run(&self, exe: &Path, ops: &[String]) -> Helper {
        let mut cmd = Command::new(exe);
        cmd.args([
            "--exact",
            "helper_entry",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .current_dir(self.dir.path())
        .env("PRXSD_MEM_HELPER", "1")
        .env("PRXSD_MEM_OPS", ops.join("\u{1f}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped());
        let mut child = spawn_grouped(&mut cmd);
        let stdin = child.stdin.take().unwrap();
        let stdout = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Helper {
            child,
            stdin,
            lines: rx,
        }
    }

    /// An untrusted (governed) helper running `ops`.
    fn governed(&self, ops: &[String]) -> Helper {
        let h = self.run(&self.helper_exe("untrusted-helper", None), ops);
        self.wait_governed(h.pid());
        h
    }

    /// The trusted original test binary running `ops` (not governed).
    fn trusted(&self, ops: &[String]) -> Helper {
        self.run(&Self::exe(), ops)
    }

    /// A trusted target process: prints `TARGET`, then waits.
    fn target(&self) -> (Helper, u32, String, i32) {
        let t = self.trusted(&ops(&["target"]));
        let (pid, addr, fd) = t.target();
        (t, pid, addr, fd)
    }

    fn entry(&self, pid: u32) -> Option<ProcTrust> {
        self.maps.lookup_pid(pid).unwrap_or(None)
    }

    fn wait_entry(&self, pid: u32, pred: impl Fn(&ProcTrust) -> bool) -> Option<ProcTrust> {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(e) = self.entry(pid)
                && pred(&e)
            {
                return Some(e);
            }
            if Instant::now() > deadline {
                return self.entry(pid);
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn wait_governed(&self, pid: u32) -> ProcTrust {
        self.wait_entry(pid, ProcTrust::governed)
            .unwrap_or_else(|| panic!("process {pid} never became governed"))
    }

    fn wait_flag(&self, pid: u32, flag: u32) -> bool {
        self.wait_entry(pid, |e| e.flags & flag != 0)
            .is_some_and(|e| e.flags & flag != 0)
    }

    fn not_governed(&self, pid: u32) -> bool {
        std::thread::sleep(Duration::from_millis(200));
        !self.entry(pid).is_some_and(|e| e.governed())
    }

    fn refused(&self) -> i64 {
        let mem = self.maps.mem_counter(MCNT_REFUSED).unwrap();
        let sp = self
            .rt
            .selfprot()
            .and_then(|s| s.maps().counter(SPC_SELF_REFUSALS).ok())
            .unwrap_or(0);
        mem + sp
    }

    /// The memory and taint services, linked, with the test's scanner and content trust.
    fn services(&self) -> Services {
        let sink = Arc::new(TestSink::default());
        let trust = Arc::new(TestTrust::default());
        let (tx, audit) = mpsc::channel();
        let scanner: Arc<dyn MemScanSink> = sink.clone();
        let content_trust: Arc<dyn ContentTrust> = trust.clone();
        let (mem, link) = MemService::start(
            self.maps.clone(),
            MemServiceConfig {
                content_trust: Some(content_trust),
                scanner: Some(scanner),
                audit: Some(tx),
            },
        )
        .unwrap();
        let layout = CgroupLayout::new(self.path("cgfake"), "/proc");
        fs::create_dir_all(layout.root()).unwrap();
        let taint = TaintService::start_with_memory(
            self.maps.clone(),
            TreePlacer::new_unchecked(layout, PlacementMode::Slice),
            None,
            None,
            Some(link),
        )
        .unwrap();
        Services {
            mem,
            _taint: taint,
            audit,
            sink,
            trust,
        }
    }

    fn load_names(&self, entries: &[(u32, String)]) {
        let compiled = CompiledNames::compile(entries.iter().map(|(c, p)| (*c, p.as_str())), &[]);
        assert!(compiled.rejected.is_empty(), "{:?}", compiled.rejected);
        let load = self.maps.load_socket_names(&compiled).unwrap();
        assert!(load.unresolved.is_empty(), "unresolved anchors: {:?}", load.unresolved);
    }

    /// Trusts every executable file mapping of a probe process (its image and
    /// libraries) and clears the scope switch, so H-1 applies. `false` when a
    /// library is not on a trust-eligible filesystem (the container lane).
    fn enable_map_hijack(&self, probe: &mut Command) -> bool {
        let mut child = spawn_grouped(probe.stdin(Stdio::null()).stdout(Stdio::null()));
        std::thread::sleep(Duration::from_millis(500));
        let maps = fs::read_to_string(format!("/proc/{}/maps", child.id())).unwrap_or_default();
        let _ = child.kill();
        let _ = child.wait();
        let mut ok = true;
        for path in exec_mappings(&maps) {
            if self.try_trust(&path, 0).is_none() {
                eprintln!(
                    "H-1 test skipped: {} is not on a trust-eligible filesystem (run in the VM lane)",
                    path.display()
                );
                ok = false;
            }
        }
        if ok {
            self.maps.set_mem_flags(0).unwrap();
        }
        ok
    }

    /// [`Self::enable_map_hijack`] for this test binary and the trusted `sleep`.
    fn enable_map_hijack_for_helpers(&self) -> bool {
        let mut me = Command::new(Self::exe());
        me.args(["--exact", "helper_entry", "--ignored", "--test-threads=1"])
            .env("PRXSD_MEM_HELPER", "1");
        self.enable_map_hijack(&mut me) && self.enable_map_hijack(Command::new(&self.sleep).arg("30"))
    }
}

impl Drop for H {
    fn drop(&mut self) {
        let _ = self.rt.unpin_all();
        if let Some(parent) = self.rt.pin_dir().parent() {
            let _ = fs::remove_dir(parent);
        }
    }
}

fn ops(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

/// The paths of the executable file mappings in a `/proc/<pid>/maps` text.
fn exec_mappings(maps: &str) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = maps
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() >= 6 && f[1].contains('x') && f[5].starts_with('/')).then(|| PathBuf::from(f[5]))
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// A system shared library that neither this test binary nor `sleep` links,
/// copied into the test directory (an untrusted object), or `None`.
fn spare_library(h: &H, name: &str) -> Option<PathBuf> {
    let dirs = [
        "/lib/x86_64-linux-gnu",
        "/usr/lib/x86_64-linux-gnu",
        "/lib/aarch64-linux-gnu",
        "/usr/lib/aarch64-linux-gnu",
        "/lib64",
        "/usr/lib64",
        "/usr/lib",
    ];
    let libs = ["libresolv.so.2", "libanl.so.1", "libutil.so.1", "libBrokenLocale.so.1"];
    let src = libs
        .iter()
        .flat_map(|l| dirs.iter().map(move |d| Path::new(d).join(l)))
        .find(|p| p.exists())?;
    let dst = h.path(name);
    fs::copy(&src, &dst).unwrap();
    Some(dst)
}

/// A runtime directory `/run/user/<RUNTIME_UID>` created by the test (N2), removed at drop.
struct RuntimeDir {
    path: PathBuf,
    created_parent: bool,
}

impl RuntimeDir {
    fn new(h: &H) -> Self {
        let parent = Path::new("/run/user");
        let created_parent = !parent.exists();
        fs::create_dir_all(parent).unwrap();
        let path = parent.join(RUNTIME_UID.to_string());
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).unwrap();
        h.maps.refresh_mem_anchors().unwrap();
        Self { path, created_parent }
    }

    fn join(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }
}

impl Drop for RuntimeDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
        if self.created_parent {
            let _ = fs::remove_dir(self.path.parent().unwrap());
        }
    }
}

fn s(p: &Path) -> String {
    p.display().to_string()
}

fn is_refused(e: i32) -> bool {
    e == EPERM || e == EACCES
}

// ── Loading ─────────────────────────────────────────────────────────────────

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn every_memory_program_attached() {
    let h = H::new();
    let links = h.rt.pin_dir().join("links");
    let names: Vec<String> = walk_names(&links);
    let mut want = vec![
        "mem_exec_ident",
        "mem_ptrace_exit",
        "mem_traceme_exit",
        "mem_key_alloc",
        "mem_key_free",
        "mem_file_free",
        "mem_listen",
        "mem_inode_mkdir",
        "mem_d_instantiate",
        "mem_sk_free",
        "mem_sweep_write",
        "mem_mmap_exit",
        "mem_mprotect_exit",
    ];
    if h.tier1() {
        want.extend([
            "mem_t1_ptrace",
            "mem_t1_traceme",
            "mem_t1_kill",
            "mem_t1_fcntl",
            "mem_t1_sigio",
            "mem_t1_kread",
            "mem_t1_kload",
            "mem_t1_prlimit",
            "mem_t1_setnice",
            "mem_t1_setsched",
            "mem_t1_setioprio",
            "mem_t1_lockdown",
            "mem_t1_ioctl",
            "mem_t1_keyperm",
            "mem_t1_ustream",
            "mem_t1_umaysend",
            "mem_t1_icreate",
            "mem_t1_imkdir",
            "mem_t1_isymlink",
            "mem_t1_ilink",
            "mem_t1_imknod",
            "mem_t1_irename",
            "mem_t1_sbmount",
            "mem_t1_movemount",
            "mem_t1_mmap",
            "mem_t1_mprotect",
            "mem_t1_fopen",
        ]);
    }
    for w in want {
        assert!(names.iter().any(|n| n == w), "{w} not pinned under {}", links.display());
    }
}

fn walk_names(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(rd) = fs::read_dir(dir) {
        for e in rd.flatten() {
            if e.file_type().is_ok_and(|t| t.is_dir()) {
                out.extend(walk_names(&e.path()));
            } else {
                out.push(e.file_name().to_string_lossy().into_owned());
            }
        }
    }
    out
}

// ── A4: ptrace, process_vm_*, /proc/<pid>/mem, pidfd_getfd (S16) ───────────

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn l1_ptrace_attach_refused() {
    let h = H::new();
    let (target, pid, _, _) = h.target();
    let before = h.refused();
    let g = h.governed(&[format!("attach,{pid}")]);
    if h.tier1() {
        assert_eq!(g.result("attach"), EPERM);
        assert!(h.refused() > before);
        assert!(target.alive());
    }
    // Control: the same attach by a process that is not governed succeeds.
    let t = h.trusted(&[format!("attach,{pid}")]);
    assert_eq!(t.result("attach"), 0);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn l1_ptrace_degraded_marks_target_hijacked() {
    // Tier 2 (no refusal): a successful foreign attach marks the target (H-2).
    let h = H::tier2();
    let (_target, pid, _, _) = h.target();
    let g = h.governed(&[format!("attach,{pid}")]);
    assert_eq!(g.result("attach"), 0, "tier 2 does not refuse the attach (D-A4)");
    assert!(h.wait_flag(pid, PT_HIJACKED), "the traced target is hijacked");
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn l1_vm_writev_refused() {
    let h = H::new();
    let (_t, pid, addr, _) = h.target();
    let g = h.governed(&[format!("vmwrite,{pid},{addr}")]);
    if h.tier1() {
        assert_eq!(g.result("vmwrite"), EPERM);
    }
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn l1_vm_readv_of_agent_refused() {
    let h = H::new();
    let (_t, pid, addr, _) = h.target();
    h.maps.protect_process(pid, None, PP_AGENT).unwrap();
    let g = h.governed(&[format!("vmread,{pid},{addr}")]);
    if h.tier1() {
        assert_eq!(g.result("vmread"), EPERM);
    }
    let t = h.trusted(&[format!("vmread,{pid},{addr}")]);
    assert_eq!(t.result("vmread"), 0, "control: not governed");
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn l1_proc_mem_write_refused() {
    let h = H::new();
    let (_t, pid, addr, _) = h.target();
    let g = h.governed(&[format!("memwrite,{pid},{addr}")]);
    if h.tier1() {
        assert!(is_refused(g.result("memwrite")));
    }
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn l1_proc_mem_read_of_agent_refused() {
    let h = H::new();
    let (_t, pid, addr, _) = h.target();
    h.maps.protect_process(pid, None, PP_AGENT).unwrap();
    let g = h.governed(&[format!("memread,{pid},{addr}")]);
    if h.tier1() {
        assert!(is_refused(g.result("memread")));
    }
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn l1_pidfd_getfd_refused() {
    let h = H::new();
    let (_t, pid, _, fd) = h.target();
    let g = h.governed(&[format!("getfd,{pid},{fd}")]);
    if h.tier1() {
        assert_eq!(g.result("getfd"), EPERM);
    }
    let t = h.trusted(&[format!("getfd,{pid},{fd}")]);
    assert_eq!(t.result("getfd"), 0, "control: not governed");
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn l1_proc_maps_and_environ_of_other_tree_refused_t1() {
    let h = H::new();
    let (_t, pid, _, _) = h.target();
    let g = h.governed(&[
        format!("open,/proc/{pid}/maps"),
        format!("open,/proc/{pid}/environ"),
        format!("open,/proc/{pid}/stat"),
    ]);
    if h.tier1() {
        assert!(is_refused(g.result("open")), "maps");
        assert!(is_refused(g.result("open")), "environ");
        assert_eq!(g.result("open"), 0, "stat is a NOAUDIT read");
    }
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn l1_yama_degraded_reported() {
    let h = H::tier2();
    let facts = h.maps.memory_facts(Tier::Tier2);
    assert_ne!(memory::degraded_rows(&facts) & D_A4, 0, "tier 2 reports D-A4");
    let t1 = memory::MemFacts {
        tier: Tier::Tier1,
        ..facts
    };
    assert_eq!(memory::degraded_rows(&t1) & D_A4, 0, "tier 1 refuses, no row");
}

// ── A6 signals, M21 core-dumping signals, SIGIO ─────────────────────────────

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn l1_signal_to_sd_refused() {
    let h = H::new();
    // The test process is sd for the programs (taint_cfg.sd_tgid). SIGWINCH and SIGCONT are harmless if delivered.
    let me = std::process::id();
    let g = h.governed(&[format!("kill,{me},28"), format!("kill,{me},18"), format!("kill,{me},0")]);
    if h.tier1() {
        assert_eq!(g.result("kill"), EPERM);
        assert_eq!(g.result("kill"), EPERM);
        assert_eq!(g.result("kill"), 0, "signal 0 only tests for existence");
    }
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn agent_signal_from_governed_refused_t1() {
    let h = H::new();
    let (agent, pid, _, _) = h.target();
    h.maps.protect_process(pid, None, PP_AGENT).unwrap();
    let g = h.governed(&[format!("kill,{pid},9")]);
    if h.tier1() {
        assert_eq!(g.result("kill"), EPERM);
        assert!(agent.alive());
    }
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn coredump_signal_from_governed_to_trusted_refused_t1() {
    let h = H::new();
    let (target, pid, _, _) = h.target();
    let g = h.governed(&[format!("kill,{pid},3")]);
    if h.tier1() {
        assert_eq!(g.result("kill"), EPERM, "SIGQUIT to a process outside the tree");
        assert!(target.alive());
    }
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn a6_sigio_kill_of_sd_refused_t1() {
    // F_SETOWN to sd is refused at the fcntl; the pipe is never armed. Tier 2
    // has no refusal (D-A6): the SIGKILL would reach the test process.
    let h = H::new();
    if !h.tier1() {
        return;
    }
    let me = std::process::id();
    let g = h.governed(&[format!("sigio,{me},9")]);
    if h.tier1() {
        assert_eq!(g.result("sigio"), EPERM);
    }
    let g = h.governed(&[format!("sigio,{me},9,ex")]);
    if h.tier1() {
        assert_eq!(g.result("sigio"), EPERM, "F_SETOWN_EX");
    }
    let g = h.governed(&[format!("sigio,{me},9,ioctl")]);
    if h.tier1() {
        assert_eq!(g.result("sigio"), EPERM, "FIOSETOWN");
    }
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn a6_sigio_kill_of_outside_process_not_delivered_t1() {
    // The owner is a process outside the tree that is not protected: the fcntl
    // succeeds, delivery is refused (file_send_sigiotask), the target lives.
    let h = H::new();
    let (target, pid, _, _) = h.target();
    let before = h.refused();
    let g = h.governed(&[format!("sigio,{pid},9")]);
    assert_eq!(g.result("sigio"), 0);
    std::thread::sleep(Duration::from_millis(300));
    if h.tier1() {
        assert!(target.alive(), "SIGKILL by SIGIO was delivered");
        assert!(h.refused() > before, "the delivery refusal is counted");
    }
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn a6_sigio_setsig_toward_protected_owner_refused_t1() {
    // The owner (a protected process) was set by a process that is not
    // governed; a governed process that inherited the descriptor sets the signal.
    let h = H::new();
    let (agent, pid, _, _) = h.target();
    h.maps.protect_process(pid, None, PP_SECPROC).unwrap();
    let mut p = [0; 2];
    // SAFETY: a pipe without O_CLOEXEC (inherited by the helper on purpose) and fcntl on it.
    unsafe {
        assert_eq!(libc::pipe(p.as_mut_ptr()), 0);
        assert_eq!(libc::fcntl(p[0], libc::F_SETOWN, pid as libc::c_int), 0);
    }
    let g = h.governed(&[format!("setsig,{},9", p[0])]);
    if h.tier1() {
        assert_eq!(g.result("setsig"), EPERM);
        assert!(agent.alive());
    }
    // SAFETY: the descriptors this test created.
    unsafe {
        libc::close(p[0]);
        libc::close(p[1]);
    }
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn a6_sigio_record_flood_still_refused_t1() {
    // MF-3: a tree that fills the record map cannot arm one more descriptor,
    // so a SIGKILL by SIGIO to a process outside the tree is never set up.
    let h = H::new();
    if !h.tier1() {
        return;
    }
    let (target, pid, _, _) = h.target();
    let before = h.maps.mem_counter(MCNT_FOWN_FULL).unwrap();
    let g = h.governed(&[format!("fownflood,70000,{pid}")]);
    let refused = g.expect("FLOOD refused ");
    assert!(
        is_refused(num(&refused)),
        "the arming past the full map is refused: {refused}"
    );
    assert!(
        is_refused(g.result("fownflood")),
        "the SIGIO owner after the flood is refused"
    );
    assert!(h.maps.mem_counter(MCNT_FOWN_FULL).unwrap() > before);
    std::thread::sleep(Duration::from_millis(300));
    assert!(target.alive());
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn a6_prlimit_cpu_of_agent_refused_t1() {
    // MF-4: the kernel's own SIGXCPU and SIGKILL after a lowered RLIMIT_CPU never pass task_kill.
    let h = H::new();
    let (agent, pid, _, _) = h.target();
    h.maps.protect_process(pid, None, PP_AGENT).unwrap();
    let (other, opid, _, _) = h.target();
    let g = h.governed(&[
        format!("prlimitcpu,{pid}"),
        format!("prlimitcpu,{opid}"),
        format!("setnice,{pid}"),
    ]);
    if h.tier1() {
        assert_eq!(g.result("prlimitcpu"), EPERM, "the agent");
        assert_eq!(g.result("prlimitcpu"), EPERM, "any process: the hook names no task");
        assert_eq!(g.result("setnice"), EPERM, "renicing the agent");
        std::thread::sleep(Duration::from_millis(1500));
        assert!(agent.alive() && other.alive());
    }
    let t = h.trusted(&[format!("prlimitcpu,{opid}")]);
    assert_eq!(t.result("prlimitcpu"), 0, "control: not governed");
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn a6_sigio_to_own_tree_still_delivered() {
    // Asynchronous I/O to the own process keeps working (SIGWINCH, blocked and waited for).
    let h = H::new();
    let g = h.governed(&ops(&["sigioself,28"]));
    assert_eq!(g.result("sigioself"), 0, "the signal arrived");
}

// ── A5: kernel code ─────────────────────────────────────────────────────────

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn l1_tainted_root_insmod_refused() {
    let h = H::new();
    let junk = h.path("junk.ko");
    fs::write(&junk, b"not a module").unwrap();
    let before = h.refused();
    let g = h.governed(&[format!("finit,{}", s(&junk))]);
    let e = g.result("finit");
    if h.tier1() {
        assert_eq!(e, EPERM);
        assert!(
            h.refused() > before,
            "refused by the kernel_read_file program, not by the kernel"
        );
    }
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn l1_tainted_root_bpf_load_refused() {
    let h = H::new();
    let t = h.trusted(&ops(&["bpfload"]));
    assert_eq!(t.result("bpfload"), 0, "control: the filter loads when not governed");
    let g = h.governed(&ops(&["bpfload"]));
    if h.tier1() {
        assert_eq!(g.result("bpfload"), EPERM);
    }
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn l1_tainted_root_dev_mem_refused() {
    let h = H::new();
    let op = if Path::new("/dev/mem").exists() {
        "open,/dev/mem"
    } else {
        "ioperm"
    };
    let name = op.split(',').next().unwrap();
    let t = h.trusted(&ops(&[op]));
    if t.result(name) != 0 {
        eprintln!("skipped: {op} fails without B0 here (no CAP_SYS_RAWIO or a locked-down kernel)");
        return;
    }
    let before = h.refused();
    let g = h.governed(&ops(&[op]));
    if h.tier1() {
        assert_eq!(g.result(name), EPERM);
        assert!(h.refused() > before);
    }
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn l1_tainted_root_kcore_refused_t1() {
    // MF-8: /proc/kcore is a confidentiality lockdown reason; it exposes every process's memory.
    let h = H::new();
    let t = h.trusted(&ops(&["open,/proc/kcore"]));
    if t.result("open") != 0 {
        eprintln!("skipped: /proc/kcore cannot be opened here without B0");
        return;
    }
    let before = h.refused();
    let g = h.governed(&ops(&["open,/proc/kcore"]));
    if h.tier1() {
        assert!(is_refused(g.result("open")));
        assert!(h.refused() > before);
    }
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn l1_tainted_root_cpu_perf_refused_t1() {
    // MF-8: a CPU-wide perf event samples every process, with no ptrace check.
    let h = H::new();
    let t = h.trusted(&ops(&["perfcpu"]));
    if t.result("perfcpu") != 0 {
        eprintln!("skipped: perf_event_open is not available here (seccomp, paranoid level or no PMU)");
        return;
    }
    if !h.maps.memory_facts(h.decision.tier).perf_hook {
        eprintln!("skipped: no perf_event_alloc hook (no CONFIG_PERF_EVENTS LSM hook)");
        return;
    }
    let before = h.refused();
    let g = h.governed(&ops(&["perfcpu"]));
    if h.tier1() {
        assert!(is_refused(g.result("perfcpu")));
        assert!(h.refused() > before);
    }
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn uinput_open_from_governed_refused_t1() {
    // A governed process creating an input device types into every window.
    let h = H::new();
    let t = h.trusted(&ops(&["uinput"]));
    if t.result("uinput") != 0 {
        eprintln!("skipped: no /dev/uinput here");
        return;
    }
    let g = h.governed(&ops(&["uinput"]));
    if h.tier1() {
        assert!(is_refused(g.result("uinput")));
    }
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn l1_userfaultfd_refused_for_untrusted() {
    let h = H::new();
    if !h.maps.memory_facts(h.decision.tier).anon_inode_hook {
        eprintln!("skipped: no inode_init_security_anon hook (before 5.12): D-A5 is reported instead");
        return;
    }
    let g = h.governed(&ops(&["uffd"]));
    if h.tier1() {
        assert_eq!(g.result("uffd"), EPERM);
    }
    let t = h.trusted(&ops(&["uffd"]));
    assert_eq!(t.result("uffd"), 0, "control: not governed");
}

// ── Terminal, keyrings ──────────────────────────────────────────────────────

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn tiocsti_from_governed_refused_t1() {
    let h = H::new();
    let g = h.governed(&ops(&["tiocsti"]));
    if h.tier1() {
        assert_eq!(g.result("tiocsti"), EPERM);
    }
    let t = h.trusted(&ops(&["tiocsti"]));
    assert_eq!(t.result("tiocsti"), 0, "control: root, not governed");
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn tiocsti_sysctl_set_or_row_t2() {
    let h = H::tier2();
    let facts = h.maps.memory_facts(Tier::Tier2);
    let rows = memory::degraded_rows(&facts);
    match facts.tiocsti {
        Tiocsti::Disabled => assert_eq!(rows & D_TTY, 0, "sysctl at 0: no D-TTY"),
        Tiocsti::Enabled | Tiocsti::Absent => assert_ne!(rows & D_TTY, 0, "D-TTY reported"),
    }
    // Production sets the sysctl; a test scope never changes the host's.
    assert!(memory::should_disable_tiocsti(Tier::Tier2, false, Tiocsti::Enabled));
    assert!(!memory::should_disable_tiocsti(Tier::Tier2, true, Tiocsti::Enabled));
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn kernel_keyring_read_from_governed_refused_t1() {
    let h = H::new();
    // A session keyring of the test's own, inherited by the helpers, with a key the test (not governed) adds.
    // SAFETY: keyctl and add_key with NUL-terminated strings that outlive the calls.
    let id = unsafe {
        let ring = c(&format!("prxsdt-{}", std::process::id()));
        assert!(
            libc::syscall(libc::SYS_keyctl, 1, ring.as_ptr()) >= 0,
            "join session keyring"
        );
        libc::syscall(
            libc::SYS_add_key,
            c("user").as_ptr(),
            c("prxsdt-secret").as_ptr(),
            b"secret".as_ptr(),
            6usize,
            -3i32,
        )
    };
    assert!(id > 0, "add_key");
    let t = h.trusted(&[format!("keyread,{id}")]);
    assert_eq!(t.result("keyread"), 0, "control: not governed");
    let before = h.refused();
    let g = h.governed(&[format!("keyread,{id}"), "keyown".to_owned()]);
    if h.tier1() {
        let kr = g.result("keyread");
        assert!(
            matches!(kr, EPERM | EACCES),
            "a key another tree created: expected EPERM or EACCES, got {kr}"
        );
        assert!(h.refused() > before, "refusal must be recorded by the BPF hook");
        assert_eq!(g.result("keyown"), 0, "a key the own tree created");
    }
}

// ── Sockets: credential agents, command servers, control sockets ───────────

/// A listener bound by a process that is not governed (the test itself), kept open.
fn listen_at(path: &Path) -> UnixListener {
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).unwrap();
    }
    UnixListener::bind(path).unwrap()
}

fn assert_connect_refused(h: &H, path: &Path) {
    let before = h.refused();
    let g = h.governed(&[format!("connect,{}", s(path))]);
    if h.tier1() {
        assert_eq!(g.result("connect"), EPERM, "{}", path.display());
        assert!(h.refused() > before);
    }
    let t = h.trusted(&[format!("connect,{}", s(path))]);
    assert_eq!(t.result("connect"), 0, "control: not governed");
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn a1_agent_socket_connect_refused() {
    let h = H::new();
    // `/…/ssh-*/agent.*`: a level-1 entry with a glob parent and a name prefix.
    h.load_names(&[(SC_CRED_AGENT, format!("{}/ssh-*/agent.*", s(h.dir.path())))]);
    let sock = h.path("ssh-XYZ/agent.4242");
    let _l = listen_at(&sock);
    assert_connect_refused(&h, &sock);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn a4_docker_socket_refused() {
    let h = H::new();
    let sock = h.path("docker.sock");
    h.load_names(&[(SC_PRIV_CONTROL, s(&sock))]);
    let _l = listen_at(&sock);
    assert_connect_refused(&h, &sock);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn socket_activated_docker_sock_refused_t1() {
    // Bound by a process named systemd (socket activation): tagged by object, not by identity.
    let h = H::new();
    let sock = h.path("activated/docker.sock");
    fs::create_dir_all(sock.parent().unwrap()).unwrap();
    h.load_names(&[(SC_PRIV_CONTROL, s(&sock))]);
    let l = h.trusted(&["comm,systemd".to_owned(), format!("listen,{}", s(&sock))]);
    assert_eq!(l.result("listen"), 0);
    assert_connect_refused(&h, &sock);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn socket_activated_gpg_agent_refused_t1() {
    let h = H::new();
    let run = RuntimeDir::new(&h);
    h.load_names(&[(SC_CRED_AGENT, "$XDG_RUNTIME_DIR/gnupg/S.gpg-agent*".to_owned())]);
    let sock = run.join("gnupg/S.gpg-agent");
    fs::create_dir_all(sock.parent().unwrap()).unwrap();
    let l = h.trusted(&["comm,systemd".to_owned(), format!("listen,{}", s(&sock))]);
    assert_eq!(l.result("listen"), 0);
    assert_connect_refused(&h, &sock);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn start_walk_tags_preexisting_activated_sockets() {
    // The listener exists before the programs load; the start walk tags it.
    let pre = tempfile::Builder::new()
        .prefix("b0-l2m-pre-")
        .tempdir_in(base_dir())
        .unwrap();
    let sock = pre.path().join("docker.sock");
    let _l = listen_at(&sock);
    let h = H::new();
    h.load_names(&[(SC_PRIV_CONTROL, s(&sock))]);
    assert!(
        h.maps.walk_unix_sockets().unwrap(),
        "the Unix socket iterator (5.17+) is needed"
    );
    assert_connect_refused(&h, &sock);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn tmux_send_keys_from_governed_refused_t1() {
    // tmux is a command server by identity (ID_CMDSRV): every listener it opens is tagged.
    let h = H::new();
    let tmux = h.helper_exe("tmux", Some(taint::ID_CMDSRV));
    let sock = h.path("tmux-0/default");
    fs::create_dir_all(sock.parent().unwrap()).unwrap();
    let l = h.run(&tmux, &[format!("listen,{}", s(&sock))]);
    assert_eq!(l.result("listen"), 0);
    assert_connect_refused(&h, &sock);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn screen_stuff_from_governed_refused_t1() {
    let h = H::new();
    let screen = h.helper_exe("screen", Some(taint::ID_CMDSRV));
    let sock = h.path("screens/S-root/4242.pts-0.host");
    fs::create_dir_all(sock.parent().unwrap()).unwrap();
    let l = h.run(&screen, &[format!("listen,{}", s(&sock))]);
    assert_eq!(l.result("listen"), 0);
    assert_connect_refused(&h, &sock);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn ssh_controlmaster_socket_refused_t1() {
    let h = H::new();
    let ssh = h.helper_exe("ssh", Some(taint::ID_CMDSRV));
    let sock = h.path("cm-root@example:22");
    let l = h.run(&ssh, &[format!("listen,{}", s(&sock))]);
    assert_eq!(l.result("listen"), 0);
    assert_connect_refused(&h, &sock);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn rootless_podman_socket_refused_t1() {
    let h = H::new();
    let run = RuntimeDir::new(&h);
    h.load_names(&[(SC_PRIV_CONTROL, "$XDG_RUNTIME_DIR/podman/podman.sock".to_owned())]);
    let sock = run.join("podman/podman.sock");
    let _l = listen_at(&sock);
    assert_connect_refused(&h, &sock);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn command_server_in_own_tree_allowed() {
    let h = H::new();
    let tmux = h.helper_exe("tmux-own", Some(taint::ID_CMDSRV));
    let sock = h.path("own/cmd.sock");
    fs::create_dir_all(sock.parent().unwrap()).unwrap();
    let mut g = h.governed(&[format!("selfserve_child,{},{},hold", s(&tmux), s(&sock))]);
    assert_eq!(
        g.result("selfserve_child"),
        0,
        "a command server started inside the tree serves the tree"
    );
    if h.tier1() {
        // Negative control: another governed tree is still refused on that SC_CMDSRV listener.
        let other = h.governed(&[format!("connect,{}", s(&sock))]);
        assert_eq!(other.result("connect"), EPERM, "another tree cannot connect to it");
    }
    g.go();
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn session_bus_tagged_for_login_after_sd_start() {
    // The runtime directory appears after the programs loaded (a login after sd start).
    let h = H::new();
    let run = RuntimeDir::new(&h);
    h.load_names(&[(memory::SC_BUS_SESSION, "$XDG_RUNTIME_DIR/bus".to_owned())]);
    let l = listen_at(&run.join("bus"));
    let tag = h
        .maps
        .socket_tag(l.as_fd())
        .unwrap()
        .expect("the bus listener is tagged at bind");
    assert_eq!(tag.class, memory::SC_BUS_SESSION);
    assert_ne!(tag.flags & memory::STAG_OBJECT, 0);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn gpg_agent_tagged_for_login_after_sd_start() {
    let h = H::new();
    let run = RuntimeDir::new(&h);
    h.load_names(&[(SC_CRED_AGENT, "$XDG_RUNTIME_DIR/gnupg/S.gpg-agent*".to_owned())]);
    let sock = run.join("gnupg/S.gpg-agent.ssh");
    let l = listen_at(&sock);
    let tag = h.maps.socket_tag(l.as_fd()).unwrap().expect("tagged at bind");
    assert_eq!(tag.class, SC_CRED_AGENT);
    assert_connect_refused(&h, &sock);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn runtime_dir_systemd_user_unit_refused_for_login_after_sd_start() {
    let h = H::new();
    let run = RuntimeDir::new(&h);
    h.load_names(&[(SC_SET_PERSIST, "$XDG_RUNTIME_DIR/systemd/user/**".to_owned())]);
    fs::create_dir_all(run.join("systemd/user")).unwrap();
    let unit = run.join("systemd/user/evil.service");
    let g = h.governed(&[format!("create,{}", s(&unit))]);
    if h.tier1() {
        assert_eq!(g.result("create"), EPERM);
        assert!(!unit.exists());
    }
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn runtime_dir_rename_into_systemd_user_refused_t1() {
    let h = H::new();
    let run = RuntimeDir::new(&h);
    h.load_names(&[(SC_SET_PERSIST, "$XDG_RUNTIME_DIR/systemd/user/**".to_owned())]);
    fs::create_dir_all(run.join("systemd/user")).unwrap();
    let staged = run.join("staged.service");
    fs::write(&staged, "[Service]\n").unwrap();
    let unit = run.join("systemd/user/staged.service");
    let g = h.governed(&[
        format!("rename,{},{}", s(&staged), s(&unit)),
        format!("link,{},{}", s(&staged), s(&unit)),
        format!("symlink,{},{}", s(&staged), s(&unit)),
        format!("rename,{},{}", s(&run.join("systemd")), s(&run.join("moved"))),
    ]);
    if h.tier1() {
        for what in ["rename", "link", "symlink", "rename"] {
            assert_eq!(g.result(what), EPERM, "{what}");
        }
        assert!(!unit.exists());
    }
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn governed_precreate_tmux_dir_refused_t1() {
    let h = H::new();
    let run = RuntimeDir::new(&h);
    h.load_names(&[(SC_CMDSRV_DIR, format!("$XDG_RUNTIME_DIR/tmux-{RUNTIME_UID}"))]);
    let d = run.join(&format!("tmux-{RUNTIME_UID}"));
    let g = h.governed(&[format!("mkdir,{}", s(&d))]);
    if h.tier1() {
        assert_eq!(g.result("mkdir"), EPERM);
        assert!(!d.exists());
    }
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn runtime_dir_long_unit_name_refused_t1() {
    // MF-5: a name too long to hash is still inside the set directory.
    let h = H::new();
    let run = RuntimeDir::new(&h);
    h.load_names(&[(SC_SET_PERSIST, "$XDG_RUNTIME_DIR/systemd/user/**".to_owned())]);
    fs::create_dir_all(run.join("systemd/user")).unwrap();
    let long = format!("{}.service", "a".repeat(90));
    let unit = run.join(&format!("systemd/user/{long}"));
    let g = h.governed(&[format!("create,{}", s(&unit))]);
    if h.tier1() {
        assert_eq!(g.result("create"), EPERM);
        assert!(!unit.exists());
    }
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn governed_squat_socket_in_existing_tmux_dir_refused_t1() {
    // MF-9: the directory exists and no server runs; the governed process binds the server's socket.
    let h = H::new();
    let run = RuntimeDir::new(&h);
    h.load_names(&[(SC_CMDSRV_DIR, format!("$XDG_RUNTIME_DIR/tmux-{RUNTIME_UID}"))]);
    let d = run.join(&format!("tmux-{RUNTIME_UID}"));
    fs::create_dir(&d).unwrap();
    let sock = d.join("default");
    let g = h.governed(&[format!("listen,{}", s(&sock))]);
    if h.tier1() {
        assert_eq!(g.result("listen"), EPERM);
        assert!(!sock.exists());
    }
    let t = h.trusted(&[format!("listen,{}", s(&sock))]);
    assert_eq!(t.result("listen"), 0, "control: the real server");
}

// ── Mounts (M7) ─────────────────────────────────────────────────────────────

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn a3_tainted_root_bind_mount_over_cron_d_refused_t1() {
    let h = H::new();
    let cron = if Path::new("/etc/cron.d").is_dir() {
        PathBuf::from("/etc/cron.d")
    } else {
        let d = h.path("etc/cron.d");
        fs::create_dir_all(&d).unwrap();
        d
    };
    let src = h.path("payload");
    fs::create_dir_all(&src).unwrap();
    // The exemption: a directory the tree created itself below /tmp.
    let own = Path::new("/tmp").join(format!("prxsdt-own-{}", std::process::id()));
    let _ = fs::remove_dir(&own);
    let g = h.governed(&[
        format!("bindmount,{},{}", s(&src), s(&cron)),
        format!("mkdir,{}", s(&own)),
        format!("bindmount,{},{}", s(&src), s(&own)),
    ]);
    if h.tier1() {
        assert_eq!(g.result("bindmount"), EPERM, "over cron.d");
        assert_eq!(g.result("mkdir"), 0);
        assert_eq!(
            g.result("bindmount"),
            0,
            "an empty directory the tree created below /tmp"
        );
    }
    let _ = fs::remove_dir(&own);
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn a3_mount_over_directory_recreated_by_others_refused_t1() {
    // MF-10: the tree created the directory, it was removed and someone else
    // created it again: another object, no exemption.
    let h = H::new();
    let src = h.path("payload2");
    fs::create_dir_all(&src).unwrap();
    let own = Path::new("/tmp").join(format!("prxsdt-re-{}", std::process::id()));
    let _ = fs::remove_dir(&own);
    let mut g = h.governed(&[
        format!("mkdir,{}", s(&own)),
        "wait".to_owned(),
        format!("bindmount,{},{}", s(&src), s(&own)),
    ]);
    assert_eq!(g.result("mkdir"), 0);
    g.expect("READY");
    fs::remove_dir(&own).unwrap();
    fs::create_dir(&own).unwrap();
    g.go();
    if h.tier1() {
        assert_eq!(
            g.result("bindmount"),
            EPERM,
            "the same tree, but not its directory any more"
        );
    }
    let _ = fs::remove_dir(&own);
}

// ── H-1, H-2, KC-5: executable mappings ─────────────────────────────────────

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn kc5_dlopen_seen_by_mmap_file() {
    let h = H::new();
    let Some(lib) = spare_library(&h, "libspare.so") else {
        eprintln!("skipped: no spare system library");
        return;
    };
    if !h.enable_map_hijack_for_helpers() {
        return;
    }
    let svc = h.services();
    let key = h.key_of(&lib);
    let t = h.trusted(&[format!("dlopen,{}", s(&lib))]);
    let ev = svc
        .audit_until(|e| e.kind == MEV_HIJACK && e.tgid == t.pid())
        .expect("security_mmap_file saw the dlopen mapping");
    assert_eq!(ev.obj, key, "the mapping named the library");
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn h_ld_preload_untrusted_hijacks() {
    let h = H::new();
    let Some(lib) = spare_library(&h, "libpreload.so") else {
        eprintln!("skipped: no spare system library");
        return;
    };
    if !h.enable_map_hijack_for_helpers() {
        return;
    }
    let mut c = spawn_grouped(
        Command::new(&h.sleep)
            .arg("30")
            .env("LD_PRELOAD", &lib)
            .stdin(Stdio::null()),
    );
    assert!(
        h.wait_flag(c.id(), PT_HIJACKED),
        "trusted sleep with an untrusted preload"
    );
    let _ = c.kill();
    let _ = c.wait();
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn h_trusted_so_mapping_does_not_hijack() {
    let h = H::new();
    let Some(lib) = spare_library(&h, "libtrusted.so") else {
        eprintln!("skipped: no spare system library");
        return;
    };
    if !h.enable_map_hijack_for_helpers() {
        return;
    }
    h.trust(&lib, 0);
    let mut c = spawn_grouped(
        Command::new(&h.sleep)
            .arg("30")
            .env("LD_PRELOAD", &lib)
            .stdin(Stdio::null()),
    );
    assert!(h.not_governed(c.id()), "a trusted library does not hijack");
    let _ = c.kill();
    let _ = c.wait();
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn l1_ldso_operand_untrusted_is_tainted() {
    let h = H::new();
    let Some(ldso) = fs::read_to_string("/proc/self/maps").ok().and_then(|m| {
        exec_mappings(&m)
            .into_iter()
            .find(|p| memory::is_loader_name(&p.file_name().unwrap().to_string_lossy()))
    }) else {
        eprintln!("skipped: no dynamic loader mapped");
        return;
    };
    if !h.enable_map_hijack_for_helpers() {
        return;
    }
    let ld = h.path(&ldso.file_name().unwrap().to_string_lossy());
    fs::copy(&ldso, &ld).unwrap();
    fs::set_permissions(&ld, fs::Permissions::from_mode(0o755)).unwrap();
    h.trust(&ld, 0);
    let operand = h.path("operand-sleep");
    fs::copy(&h.sleep, &operand).unwrap();
    let mut c = spawn_grouped(Command::new(&ld).arg(&operand).arg("30").stdin(Stdio::null()));
    assert!(
        h.wait_flag(c.id(), PT_UNTRUSTED),
        "ld.so ./x takes the operand's identity"
    );
    let _ = c.kill();
    let _ = c.wait();
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn h_untrusted_so_mapped_into_trusted_python_hijacks() {
    let h = H::new();
    let Some(py_src) = which_opt("python3") else {
        eprintln!("skipped: no python3");
        return;
    };
    let Some(lib) = spare_library(&h, "libpy.so") else {
        eprintln!("skipped: no spare system library");
        return;
    };
    let py = h.path("python3");
    fs::copy(&py_src, &py).unwrap();
    fs::set_permissions(&py, fs::Permissions::from_mode(0o755)).unwrap();
    h.trust(&py, taint::ID_INTERP);
    // Trust what python and ctypes map themselves, so only the copied library is untrusted.
    if !h.enable_map_hijack(Command::new(&py).args(["-c", "import ctypes, time; time.sleep(30)"])) {
        return;
    }
    let svc = h.services();
    let key = h.key_of(&lib);
    let code = format!("import ctypes, time; ctypes.CDLL('{}'); time.sleep(30)", s(&lib));
    let mut c = spawn_grouped(Command::new(&py).args(["-c", &code]).stdin(Stdio::null()));
    assert!(h.wait_flag(c.id(), PT_HIJACKED));
    let ev = svc
        .audit_until(|e| e.kind == MEV_HIJACK && e.tgid == c.id())
        .expect("hijack record");
    assert_eq!(ev.obj, key);
    let _ = c.kill();
    let _ = c.wait();
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn h_credential_process_untrusted_mapping_refused() {
    let h = H::new();
    if !h.tier1() {
        return;
    }
    let Some(lib) = spare_library(&h, "libcred.so") else {
        eprintln!("skipped: no spare system library");
        return;
    };
    if !h.enable_map_hijack_for_helpers() {
        return;
    }
    let agent = h.helper_exe("ssh-agent", Some(memory::ID_CREDPROC));
    let before = h.refused();
    let t = h.run(&agent, &[format!("dlopen,{}", s(&lib))]);
    assert_eq!(t.result("dlopen"), 1, "the mapping is refused, so dlopen fails");
    assert!(h.refused() > before);
    assert!(h.not_governed(t.pid()), "refused, not flagged");
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn l1_refuse_option_blocks_mapping() {
    let h = H::new();
    if !h.tier1() {
        return;
    }
    let Some(lib) = spare_library(&h, "libopt.so") else {
        eprintln!("skipped: no spare system library");
        return;
    };
    if !h.enable_map_hijack_for_helpers() {
        return;
    }
    h.maps.set_mem_flags(MCFG_REFUSE_UNTRUSTED_MAP).unwrap();
    let t = h.trusted(&[format!("dlopen,{}", s(&lib))]);
    assert_eq!(t.result("dlopen"), 1, "X-6: every H-1 mapping refused");
}

#[test]
#[ignore = "root only: BPF; run in the rootful container; needs B0-L3"]
fn h_hijacked_shell_refused_ssh_key() {
    // The layer 1 half: the hijacked shell is governed. Refusing its read of
    // the key file is the file layer's (B0-L3), asserted there.
    let h = H::new();
    let Some(lib) = spare_library(&h, "libshell.so") else {
        eprintln!("skipped: no spare system library");
        return;
    };
    if !h.enable_map_hijack_for_helpers() {
        return;
    }
    let t = h.trusted(&[format!("dlopen,{}", s(&lib))]);
    assert_eq!(t.result("dlopen"), 0);
    assert!(h.wait_flag(t.pid(), PT_HIJACKED));
    assert!(h.entry(t.pid()).is_some_and(|e| e.governed()));
}

// ── L1-6, L1-7: memory-only exec, W→X, the scan trigger ─────────────────────

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn l1_memfd_exec_by_untrusted_is_governed_and_scanned() {
    let h = H::new();
    let svc = h.services();
    let g = h.governed(&[format!("memfdexec,{},30", s(&h.sleep))]);
    let pid = g.pid();
    assert!(h.wait_flag(pid, PT_UNTRUSTED), "a governed process stays governed");
    svc.audit_until(|e| e.kind == MEV_MEMEXEC && e.tgid == pid)
        .expect("memory-only exec record");
    let deadline = Instant::now() + WAIT;
    while svc.scans_of(pid).is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        svc.scans_of(pid)
            .iter()
            .any(|r| r.trigger == MemTrigger::MemoryOnlyExec),
        "the memory scan was triggered"
    );
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn l1_memfd_clone_of_trusted_binary_cleared_by_hash() {
    let h = H::new();
    let svc = h.services();
    let sha: [u8; 32] = sha2::Sha256::digest(fs::read(&h.sleep).unwrap()).into();
    svc.trust.sha.lock().insert(sha);
    let t = h.trusted(&[format!("memfdexec,{},30", s(&h.sleep))]);
    let pid = t.pid();
    let e = h.wait_entry(pid, |e| e.flags & PT_PENDING_HASH == 0);
    assert!(
        e.is_none_or(|e| e.flags & PT_UNTRUSTED == 0),
        "a trusted hash clears the pending flag: {e:?}"
    );
    assert!(h.not_governed(pid));
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn l1_memfd_payload_exec_of_trusted_binary_stays_governed() {
    // MF-2: memory-only code that execs a trusted file at once must not be
    // cleared by the hash of that file.
    let h = H::new();
    let svc = h.services();
    let sha: [u8; 32] = sha2::Sha256::digest(fs::read(&h.sleep).unwrap()).into();
    svc.trust.sha.lock().insert(sha);
    let sh = which("sh");
    let t = h.trusted(&[format!("memfdsh,{},{},30", s(&sh), s(&h.sleep))]);
    let pid = t.pid();
    assert!(
        h.wait_flag(pid, PT_UNTRUSTED),
        "the exec of a pending process is untrusted"
    );
    std::thread::sleep(Duration::from_millis(500));
    assert!(
        h.entry(pid).is_some_and(|e| e.governed()),
        "still governed after the service ran: {:?}",
        h.entry(pid)
    );
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn l1_ldso_memfd_operand_is_governed() {
    // MF-6: `ld.so /proc/self/fd/N` runs a memfd payload under a trusted loader.
    let h = H::new();
    let Some(ldso) = fs::read_to_string("/proc/self/maps").ok().and_then(|m| {
        exec_mappings(&m)
            .into_iter()
            .find(|p| memory::is_loader_name(&p.file_name().unwrap().to_string_lossy()))
    }) else {
        eprintln!("skipped: no dynamic loader mapped");
        return;
    };
    let ld = h.path(&ldso.file_name().unwrap().to_string_lossy());
    fs::copy(&ldso, &ld).unwrap();
    fs::set_permissions(&ld, fs::Permissions::from_mode(0o755)).unwrap();
    h.trust(&ld, 0);
    let t = h.trusted(&[format!("ldsomemfd,{},{},30", s(&ld), s(&h.sleep))]);
    assert!(
        h.wait_flag(t.pid(), PT_UNTRUSTED),
        "the memfd operand is untrusted code"
    );
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn h_unlinked_untrusted_so_still_hijacks() {
    // MF-7: unlinking a planted library between open and mmap does not make it memory.
    let h = H::new();
    let Some(lib) = spare_library(&h, "libgone.so") else {
        eprintln!("skipped: no spare system library");
        return;
    };
    if !h.enable_map_hijack_for_helpers() {
        return;
    }
    let t = h.trusted(&[format!("mapxdel,{}", s(&lib))]);
    assert_eq!(t.result("mapxdel"), 0);
    assert!(h.wait_flag(t.pid(), PT_HIJACKED));
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn l1_deleted_file_exec_is_untrusted() {
    let h = H::new();
    let _svc = h.services();
    let dst = h.path("deleted-sleep");
    let t = h.trusted(&[format!("delexec,{},{},30", s(&h.sleep), s(&dst))]);
    assert!(
        h.wait_flag(t.pid(), PT_UNTRUSTED),
        "an unlinked image with an unknown hash"
    );
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn l1_wx_transition_by_untrusted_triggers_scan() {
    let h = H::new();
    let svc = h.services();
    let g = h.governed(&ops(&["wx"]));
    assert_eq!(g.result("wx"), 0);
    let deadline = Instant::now() + WAIT;
    while svc.scans_of(g.pid()).is_empty() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    let scans = svc.scans_of(g.pid());
    assert!(scans.iter().any(|r| r.trigger == MemTrigger::WriteExec), "{scans:?}");
    assert!(scans.iter().all(|r| r.region.is_some()), "the region is passed on");
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn l1_jit_in_trusted_process_not_flagged() {
    let h = H::new();
    let svc = h.services();
    let before = h.maps.mem_counter(MCNT_NONGOV_WX).unwrap();
    let t = h.trusted(&ops(&["wx"]));
    assert_eq!(t.result("wx"), 0);
    assert!(h.not_governed(t.pid()));
    assert!(
        svc.scans_of(t.pid()).is_empty(),
        "no scan for a process that is not governed"
    );
    assert!(h.maps.mem_counter(MCNT_NONGOV_WX).unwrap() > before, "counted only");
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn memscan_trigger_rate_limited() {
    let h = H::new();
    let svc = h.services();
    let g = h.governed(&ops(&["wxn,20"]));
    assert_eq!(g.result("wxn"), 0);
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(svc.scans_of(g.pid()).len(), 1, "one scan per process per 2 s");
    let records = std::iter::from_fn(|| svc.audit.try_recv().ok())
        .filter(|e| e.tgid == g.pid())
        .count();
    assert!(records >= 20, "every transition is recorded: {records}");
}

// ── TR-7 G2: writes to mapped trusted objects ───────────────────────────────

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn governed_write_open_of_trusted_object_refused_t1() {
    let h = H::new();
    if !h.tier1() {
        return;
    }
    let lib = h.path("libmapped.so");
    fs::write(&lib, vec![0u8; 8192]).unwrap();
    h.trust(&lib, 0);
    let _m = h.trusted(&[format!("mapx,{}", s(&lib))]);
    let g = h.governed(&[format!("openw,{}", s(&lib))]);
    assert_eq!(g.result("openw"), EPERM);
    assert!(
        h.maps.trusted(&h.key_of(&lib)).unwrap().is_some(),
        "a refused write keeps the trust"
    );
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn marking_write_over_mapped_trusted_lib_refused_t1() {
    let h = H::new();
    if !h.tier1() {
        return;
    }
    let lib = h.path("libmarked.so");
    fs::write(&lib, vec![0u8; 8192]).unwrap();
    let key = h.trust(&lib, 0);
    let m = h.trusted(&[format!("mapx,{}", s(&lib))]);
    assert_eq!(m.result("mapx"), 0);
    // A trusted writer that received network data (TR-5, PT_NETREAD): not governed, but it marks its writes.
    let mut w = h.trusted(&ops(&["wait", &format!("openw,{}", s(&lib))]));
    w.expect("READY");
    h.maps.or_flags(w.pid(), None, PT_NETREAD).unwrap();
    let before = h.refused();
    w.go();
    assert_eq!(w.result("openw"), EPERM);
    assert!(h.refused() > before);
    assert!(
        h.maps.trusted(&key).unwrap().is_some(),
        "the mapped library keeps its trust"
    );
    assert!(h.not_governed(w.pid()), "refused, not governed");
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn governed_write_of_mapped_trusted_lib_marks_mappers_hijacked_t2() {
    let h = H::tier2();
    let _svc = h.services();
    let lib = h.path("libswept.so");
    fs::write(&lib, vec![0u8; 8192]).unwrap();
    let key = h.trust(&lib, 0);
    let mut m = h.trusted(&[format!("mapx,{}", s(&lib)), "wait".to_owned()]);
    assert_eq!(m.result("mapx"), 0);
    let g = h.governed(&[format!("openw,{}", s(&lib))]);
    assert!(
        h.wait_flag(m.pid(), PT_HIJACKED),
        "the mapper is marked by the sweep (pending={:?}, mappers={:?}, m_entry={:?}, g_entry={:?})",
        h.maps.sweep_pending(),
        h.maps.sweep_mappers(&key),
        h.entry(m.pid()),
        h.entry(g.pid()),
    );
    assert_eq!(g.result("openw"), 0, "the writer resumes after the sweep");
    m.go();
}

#[test]
#[ignore = "root only: BPF; run in the rootful container"]
fn trusted_inplace_write_ends_trust_for_new_exec_and_mmap() {
    let h = H::new();
    let bin = h.path("inplace-sleep");
    fs::copy(&h.sleep, &bin).unwrap();
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    let key = h.trust(&bin, 0);
    let w = h.trusted(&[format!("openw,{}", s(&bin))]);
    assert_eq!(w.result("openw"), 0, "a writer that is neither governed nor marking");
    assert!(
        h.maps.trusted(&key).unwrap().is_none(),
        "the write-open ended the trust"
    );
    drop(w);
    let mut c = spawn_grouped(Command::new(&bin).arg("30").stdin(Stdio::null()));
    assert!(h.wait_flag(c.id(), PT_UNTRUSTED), "a new exec is untrusted");
    let _ = c.kill();
    let _ = c.wait();
    if h.enable_map_hijack_for_helpers() {
        let t = h.trusted(&[format!("mapx,{}", s(&bin))]);
        assert_eq!(t.result("mapx"), 0);
        assert!(h.wait_flag(t.pid(), PT_HIJACKED), "a new executable mapping hijacks");
    }
}
