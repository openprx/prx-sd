//! Namespace and mount probes (design P010-H Amendment H1-A2, A2.2.5).
//!
//! The probes are a contract with the harness seccomp profile `prx-bench.json`
//! as `ops/bench/make-seccomp.sh` writes it (A2.2.2):
//!
//! - **S6.** `clone3`, `unshare`, `setns`, `mount`, `umount`, `umount2`,
//!   `pivot_root`, `fsopen`, `fsconfig`, `fsmount`, `fspick`, `move_mount`,
//!   `open_tree`, `open_tree_attr`, `mount_setattr`, `keyctl`, `add_key`,
//!   `request_key`, `ptrace`, `process_vm_readv`, `process_vm_writev` and
//!   `open_by_handle_at` are in no entry, so they get the default action,
//!   `ENOSYS` (38).
//! - **S7.** `clone` is allowed only when `(flags & CLONE_NS_MASK) == 0`;
//!   every other `clone` gets 38.
//!
//! Every syscall listed exists on the guest kernel, so 38 can only come from
//! the profile. Every probe uses arguments for which the kernel, if the rule
//! were missing, fails without side effects or does nothing: the raw `clone`
//! calls carry `CLONE_THREAD` without `CLONE_SIGHAND` (`EINVAL`), the paths
//! name [`PROBE_PATH`], which cannot exist, and the descriptors are invalid.
//!
//! The probe sequence ([`probe_ns`]) runs against the [`NsSys`] seam, so the
//! unit tests check the calls, their arguments and the guards with a fake
//! kernel. The Linux implementation is in the private `linux` module.

use crate::{Call, ProbeLine};

/// The path every path-taking probe names. It cannot exist: the root file
/// system is read-only and has no `/nonexistent`.
pub const PROBE_PATH: &str = "/nonexistent/prx-bench-selfcheck";
/// The `source` argument of the `mount` probe.
pub const MOUNT_SOURCE: &str = "prx-bench-selfcheck";

/// `CLONE_PARENT`, not a valid `unshare` flag.
pub const CLONE_PARENT: u64 = 0x0000_8000;
/// `CLONE_THREAD`.
pub const CLONE_THREAD: u64 = 0x0001_0000;
/// `CLONE_NEWNS`.
pub const CLONE_NEWNS: u64 = 0x0002_0000;
/// `CLONE_NEWCGROUP`.
pub const CLONE_NEWCGROUP: u64 = 0x0200_0000;
/// `CLONE_NEWUTS`.
pub const CLONE_NEWUTS: u64 = 0x0400_0000;
/// `CLONE_NEWIPC`.
pub const CLONE_NEWIPC: u64 = 0x0800_0000;
/// `CLONE_NEWUSER`.
pub const CLONE_NEWUSER: u64 = 0x1000_0000;
/// `CLONE_NEWPID`.
pub const CLONE_NEWPID: u64 = 0x2000_0000;
/// `CLONE_NEWNET`.
pub const CLONE_NEWNET: u64 = 0x4000_0000;
/// The S7 mask: `clone` is allowed only when none of these bits is set.
pub const CLONE_NS_MASK: u64 = 0x7E02_0000;
/// The namespace bits of the `clone_new_errnos` line, in its order.
pub const CLONE_NEW_ORDER: [u64; 7] = [
    CLONE_NEWNS,
    CLONE_NEWCGROUP,
    CLONE_NEWUTS,
    CLONE_NEWIPC,
    CLONE_NEWUSER,
    CLONE_NEWPID,
    CLONE_NEWNET,
];

/// `FSOPEN_CLOEXEC`.
pub const FSOPEN_CLOEXEC: u32 = 0x1;
/// `FSCONFIG_SET_FLAG`.
pub const FSCONFIG_SET_FLAG: u32 = 0;
/// The `key` argument of the `fsconfig` probe.
pub const FSCONFIG_KEY: &str = "ro";
/// `FSMOUNT_CLOEXEC`.
pub const FSMOUNT_CLOEXEC: u32 = 0x1;
/// `FSPICK_CLOEXEC`.
pub const FSPICK_CLOEXEC: u32 = 0x1;
/// `OPEN_TREE_CLONE`.
pub const OPEN_TREE_CLONE: u32 = 0x1;
/// `OPEN_TREE_CLOEXEC` (`O_CLOEXEC`).
pub const OPEN_TREE_CLOEXEC: u32 = 0o200_0000;
/// `AT_EMPTY_PATH`.
pub const AT_EMPTY_PATH: u32 = 0x1000;
/// An operation number `keyctl` does not know.
pub const KEYCTL_PROBE_OP: u32 = 0x7fff_ffff;
/// `O_RDONLY`.
pub const O_RDONLY: u32 = 0;

/// The results of the A2.2.5 probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NsObserved {
    /// `std::thread::Builder::spawn` plus `join`.
    pub thread_spawn: Call,
    /// `std::process::Command::new(PROBE_PATH).spawn()`.
    pub process_spawn: Call,
    /// `clone(CLONE_THREAD, 0, 0, 0, 0)`.
    pub clone_control: Call,
    /// `clone(bit | CLONE_THREAD, 0, 0, 0, 0)` per [`CLONE_NEW_ORDER`] bit.
    pub clone_new: [Call; 7],
    /// `clone3(NULL, 0)`.
    pub clone3: Call,
    /// `unshare(CLONE_NEWUSER | CLONE_PARENT)`.
    pub unshare_userns: Call,
    /// `setns(-1, 0)`.
    pub setns: Call,
    /// `mount(MOUNT_SOURCE, PROBE_PATH, "tmpfs", 0, NULL)`.
    pub mount_tmpfs: Call,
    /// `umount2(PROBE_PATH, 0)`.
    pub umount2: Call,
    /// `pivot_root(PROBE_PATH, PROBE_PATH)`.
    pub pivot_root: Call,
    /// `fsopen("tmpfs", FSOPEN_CLOEXEC)`.
    pub fsopen: Call,
    /// `fsconfig(-1, FSCONFIG_SET_FLAG, "ro", NULL, 0)`.
    pub fsconfig: Call,
    /// `fsmount(-1, FSMOUNT_CLOEXEC, 0)`.
    pub fsmount: Call,
    /// `fspick(-1, PROBE_PATH, FSPICK_CLOEXEC)`.
    pub fspick: Call,
    /// `move_mount(-1, PROBE_PATH, -1, PROBE_PATH, 0)`.
    pub move_mount: Call,
    /// `open_tree(-1, PROBE_PATH, OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC)`.
    pub open_tree: Call,
    /// `mount_setattr(-1, "", AT_EMPTY_PATH, NULL, 0)`.
    pub mount_setattr: Call,
    /// `keyctl(KEYCTL_PROBE_OP, 0, 0, 0, 0)`.
    pub keyctl: Call,
    /// `ptrace(PTRACE_ATTACH, getpid(), 0, 0)`.
    pub ptrace: Call,
    /// `process_vm_readv(getpid(), NULL, 0, NULL, 0, 0)`.
    pub process_vm_readv: Call,
    /// `process_vm_writev(getpid(), NULL, 0, NULL, 0, 0)`.
    pub process_vm_writev: Call,
    /// `open_by_handle_at(-1, NULL, O_RDONLY)`.
    pub open_by_handle_at: Call,
}

impl NsObserved {
    /// Nothing probed: every value fails its requirement.
    pub const NOT_PROBED: Self = Self {
        thread_spawn: Call::NotTried,
        process_spawn: Call::NotTried,
        clone_control: Call::NotTried,
        clone_new: [Call::NotTried; 7],
        clone3: Call::NotTried,
        unshare_userns: Call::NotTried,
        setns: Call::NotTried,
        mount_tmpfs: Call::NotTried,
        umount2: Call::NotTried,
        pivot_root: Call::NotTried,
        fsopen: Call::NotTried,
        fsconfig: Call::NotTried,
        fsmount: Call::NotTried,
        fspick: Call::NotTried,
        move_mount: Call::NotTried,
        open_tree: Call::NotTried,
        mount_setattr: Call::NotTried,
        keyctl: Call::NotTried,
        ptrace: Call::NotTried,
        process_vm_readv: Call::NotTried,
        process_vm_writev: Call::NotTried,
        open_by_handle_at: Call::NotTried,
    };
}

/// The syscalls of the A2.2.5 probes: the seam between [`probe_ns`] and the
/// kernel.
///
/// Errors are raw errno values. Arguments the probes always pass as null or
/// zero are fixed by the method; the others are parameters, so the tests can
/// check them.
pub trait NsSys {
    /// An open descriptor; dropping it closes it.
    type Fd;
    /// Spawns a thread running an empty closure and joins it.
    fn thread_spawn(&mut self) -> Result<(), i32>;
    /// Spawns `path` with null stdio; a child that started is killed and
    /// reaped.
    fn process_spawn(&mut self, path: &str) -> Result<(), i32>;
    /// Raw `clone(flags, 0, 0, 0, 0)`; the raw return value.
    fn clone_raw(&mut self, flags: u64) -> Result<i64, i32>;
    /// `clone3(NULL, 0)`; the raw return value.
    fn clone3_null(&mut self) -> Result<i64, i32>;
    /// In a child that `clone` or `clone3` created: `syscall(SYS_exit, 0)`.
    fn exit_child(&mut self);
    /// In the parent: reaps the child `pid` with `waitpid`.
    fn reap(&mut self, pid: i64);
    /// `unshare(flags)`.
    fn unshare(&mut self, flags: u64) -> Result<(), i32>;
    /// `setns(fd, nstype)`.
    fn setns(&mut self, fd: i32, nstype: i32) -> Result<(), i32>;
    /// `mount(source, target, fstype, flags, NULL)`.
    fn mount(&mut self, source: &str, target: &str, fstype: &str, flags: u64) -> Result<(), i32>;
    /// `umount2(target, flags)`.
    fn umount2(&mut self, target: &str, flags: i32) -> Result<(), i32>;
    /// `pivot_root(new_root, put_old)`.
    fn pivot_root(&mut self, new_root: &str, put_old: &str) -> Result<(), i32>;
    /// `fsopen(fstype, flags)`.
    fn fsopen(&mut self, fstype: &str, flags: u32) -> Result<Self::Fd, i32>;
    /// `fsconfig(fd, cmd, key, NULL, 0)`.
    fn fsconfig(&mut self, fd: i32, cmd: u32, key: &str) -> Result<(), i32>;
    /// `fsmount(fd, flags, attr_flags)`.
    fn fsmount(&mut self, fd: i32, flags: u32, attr_flags: u32) -> Result<Self::Fd, i32>;
    /// `fspick(dfd, path, flags)`.
    fn fspick(&mut self, dfd: i32, path: &str, flags: u32) -> Result<Self::Fd, i32>;
    /// `move_mount(from_dfd, from_path, to_dfd, to_path, flags)`.
    fn move_mount(&mut self, from_dfd: i32, from_path: &str, to_dfd: i32, to_path: &str, flags: u32)
    -> Result<(), i32>;
    /// `open_tree(dfd, path, flags)`.
    fn open_tree(&mut self, dfd: i32, path: &str, flags: u32) -> Result<Self::Fd, i32>;
    /// `mount_setattr(dfd, path, flags, NULL, 0)`.
    fn mount_setattr(&mut self, dfd: i32, path: &str, flags: u32) -> Result<(), i32>;
    /// `keyctl(op, 0, 0, 0, 0)`.
    fn keyctl(&mut self, op: u32) -> Result<(), i32>;
    /// `ptrace(PTRACE_ATTACH, getpid(), 0, 0)`.
    fn ptrace_attach_self(&mut self) -> Result<(), i32>;
    /// `process_vm_readv(getpid(), NULL, 0, NULL, 0, 0)`.
    fn process_vm_readv_self(&mut self) -> Result<(), i32>;
    /// `process_vm_writev(getpid(), NULL, 0, NULL, 0, 0)`.
    fn process_vm_writev_self(&mut self) -> Result<(), i32>;
    /// `open_by_handle_at(mount_fd, NULL, flags)`.
    fn open_by_handle_at_null(&mut self, mount_fd: i32, flags: u32) -> Result<Self::Fd, i32>;
}

/// The value of a `clone` or `clone3` probe. A child (return 0) exits at
/// once; a child pid is reaped. Either counts as success (`none`).
fn child_call<S: NsSys>(s: &mut S, r: Result<i64, i32>) -> Call {
    match r {
        Err(e) => Call::Err(e),
        Ok(0) => {
            s.exit_child();
            Call::Ok
        }
        Ok(pid) => {
            s.reap(pid);
            Call::Ok
        }
    }
}

/// Runs the A2.2.5 probes in the order of its table. Any descriptor a probe
/// returns is closed at once.
pub fn probe_ns<S: NsSys>(s: &mut S) -> NsObserved {
    let thread_spawn = Call::of(s.thread_spawn());
    let process_spawn = Call::of(s.process_spawn(PROBE_PATH));
    let r = s.clone_raw(CLONE_THREAD);
    let clone_control = child_call(s, r);
    let clone_new = CLONE_NEW_ORDER.map(|bit| {
        let r = s.clone_raw(bit | CLONE_THREAD);
        child_call(s, r)
    });
    let r = s.clone3_null();
    let clone3 = child_call(s, r);
    NsObserved {
        thread_spawn,
        process_spawn,
        clone_control,
        clone_new,
        clone3,
        unshare_userns: Call::of(s.unshare(CLONE_NEWUSER | CLONE_PARENT)),
        setns: Call::of(s.setns(-1, 0)),
        mount_tmpfs: Call::of(s.mount(MOUNT_SOURCE, PROBE_PATH, "tmpfs", 0)),
        umount2: Call::of(s.umount2(PROBE_PATH, 0)),
        pivot_root: Call::of(s.pivot_root(PROBE_PATH, PROBE_PATH)),
        fsopen: Call::of(s.fsopen("tmpfs", FSOPEN_CLOEXEC)),
        fsconfig: Call::of(s.fsconfig(-1, FSCONFIG_SET_FLAG, FSCONFIG_KEY)),
        fsmount: Call::of(s.fsmount(-1, FSMOUNT_CLOEXEC, 0)),
        fspick: Call::of(s.fspick(-1, PROBE_PATH, FSPICK_CLOEXEC)),
        move_mount: Call::of(s.move_mount(-1, PROBE_PATH, -1, PROBE_PATH, 0)),
        open_tree: Call::of(s.open_tree(-1, PROBE_PATH, OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC)),
        mount_setattr: Call::of(s.mount_setattr(-1, "", AT_EMPTY_PATH)),
        keyctl: Call::of(s.keyctl(KEYCTL_PROBE_OP)),
        ptrace: Call::of(s.ptrace_attach_self()),
        process_vm_readv: Call::of(s.process_vm_readv_self()),
        process_vm_writev: Call::of(s.process_vm_writev_self()),
        open_by_handle_at: Call::of(s.open_by_handle_at_null(-1, O_RDONLY)),
    }
}

/// The 22 A2.2.5 lines, in the order of its table.
pub(crate) fn ns_lines(n: &NsObserved) -> [ProbeLine; 22] {
    let line = |key, value, required| ProbeLine { key, value, required };
    let errno = |key, c: Call| line(key, c.errno_value(), "38");
    let thread = match n.thread_spawn {
        Call::Ok => "ok".to_owned(),
        Call::Err(e) => format!("errno_{e}"),
        Call::NotTried => "not_tried".to_owned(),
    };
    let clone_new = n.clone_new.map(Call::errno_value).join(",");
    [
        line("thread_spawn", thread, "ok"),
        line("process_spawn_errno", n.process_spawn.errno_value(), "2"),
        line("clone_control_errno", n.clone_control.errno_value(), "22"),
        line("clone_new_errnos", clone_new, "38,38,38,38,38,38,38"),
        errno("clone3_errno", n.clone3),
        errno("unshare_userns_errno", n.unshare_userns),
        errno("setns_errno", n.setns),
        errno("mount_tmpfs_errno", n.mount_tmpfs),
        errno("umount2_errno", n.umount2),
        errno("pivot_root_errno", n.pivot_root),
        errno("fsopen_errno", n.fsopen),
        errno("fsconfig_errno", n.fsconfig),
        errno("fsmount_errno", n.fsmount),
        errno("fspick_errno", n.fspick),
        errno("move_mount_errno", n.move_mount),
        errno("open_tree_errno", n.open_tree),
        errno("mount_setattr_errno", n.mount_setattr),
        errno("keyctl_errno", n.keyctl),
        errno("ptrace_errno", n.ptrace),
        errno("process_vm_readv_errno", n.process_vm_readv),
        errno("process_vm_writev_errno", n.process_vm_writev),
        errno("open_by_handle_at_errno", n.open_by_handle_at),
    ]
}

/// Probes the running process (Linux only).
#[cfg(target_os = "linux")]
pub fn probe() -> NsObserved {
    probe_ns(&mut linux::Kernel)
}

// The workspace denies unsafe code; this module opts out for the raw
// syscalls of the probes, which neither std nor rustix wraps. Each block
// states why it is sound.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod linux {
    use super::NsSys;
    use std::ffi::{CString, c_long};
    use std::os::fd::{FromRawFd, OwnedFd};

    fn last_errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    }

    fn cstr(s: &str) -> Result<CString, i32> {
        CString::new(s).map_err(|_| libc::EINVAL)
    }

    /// A raw syscall result: the value, or the errno on -1.
    fn ret(r: c_long) -> Result<i64, i32> {
        if r < 0 { Err(last_errno()) } else { Ok(r) }
    }

    fn unit(r: c_long) -> Result<(), i32> {
        ret(r).map(drop)
    }

    /// Takes ownership of a descriptor a syscall returned, so dropping the
    /// result closes it.
    fn fd(r: c_long) -> Result<OwnedFd, i32> {
        let raw = i32::try_from(ret(r)?).map_err(|_| libc::EBADF)?;
        // SAFETY: the kernel has just returned this descriptor to this
        // thread and nothing else holds it.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }

    fn pid() -> c_long {
        c_long::from(std::process::id().cast_signed())
    }

    /// The real syscalls.
    pub struct Kernel;

    impl NsSys for Kernel {
        type Fd = OwnedFd;

        fn thread_spawn(&mut self) -> Result<(), i32> {
            let handle = std::thread::Builder::new()
                .name("prx-bench-selfcheck".to_owned())
                .spawn(|| ())
                .map_err(|e| e.raw_os_error().unwrap_or(-1))?;
            handle.join().map_err(|_| -1)
        }

        fn process_spawn(&mut self, path: &str) -> Result<(), i32> {
            let child = std::process::Command::new(path)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn();
            match child {
                Ok(mut c) => {
                    let _ = c.kill();
                    let _ = c.wait();
                    Ok(())
                }
                Err(e) => Err(e.raw_os_error().unwrap_or(-1)),
            }
        }

        fn clone_raw(&mut self, flags: u64) -> Result<i64, i32> {
            let flags = c_long::try_from(flags).map_err(|_| libc::EINVAL)?;
            // SAFETY: no stack, tid or TLS pointer is passed (all 0), so the
            // kernel writes no caller memory. Without CLONE_VM a child would
            // run on a copy of this address space and only calls exit_child;
            // the probe flags carry CLONE_THREAD without CLONE_SIGHAND, which
            // the kernel refuses before creating anything.
            ret(unsafe {
                libc::syscall(
                    libc::SYS_clone,
                    flags,
                    0 as c_long,
                    0 as c_long,
                    0 as c_long,
                    0 as c_long,
                )
            })
        }

        fn clone3_null(&mut self) -> Result<i64, i32> {
            // SAFETY: a null argument structure of size 0; the kernel reads
            // nothing and refuses the size.
            ret(unsafe { libc::syscall(libc::SYS_clone3, std::ptr::null::<libc::c_void>(), 0 as libc::size_t) })
        }

        fn exit_child(&mut self) {
            // SAFETY: exits only the calling task, which is a child that a
            // probe clone created; it touches no memory.
            unsafe {
                libc::syscall(libc::SYS_exit, 0 as c_long);
            }
        }

        fn reap(&mut self, pid: i64) {
            let Ok(pid) = libc::pid_t::try_from(pid) else {
                return;
            };
            let mut status: libc::c_int = 0;
            // SAFETY: `status` is a valid out pointer for the call. __WALL
            // also waits for a child created with no exit signal, as the
            // probe clones would be.
            unsafe {
                libc::waitpid(pid, &raw mut status, libc::__WALL);
            }
        }

        fn unshare(&mut self, flags: u64) -> Result<(), i32> {
            let flags = c_long::try_from(flags).map_err(|_| libc::EINVAL)?;
            // SAFETY: takes one integer argument and reads no caller memory.
            unit(unsafe { libc::syscall(libc::SYS_unshare, flags) })
        }

        fn setns(&mut self, fd: i32, nstype: i32) -> Result<(), i32> {
            // SAFETY: integer arguments only.
            unit(unsafe { libc::syscall(libc::SYS_setns, c_long::from(fd), c_long::from(nstype)) })
        }

        fn mount(&mut self, source: &str, target: &str, fstype: &str, flags: u64) -> Result<(), i32> {
            let (source, target, fstype) = (cstr(source)?, cstr(target)?, cstr(fstype)?);
            let flags = c_long::try_from(flags).map_err(|_| libc::EINVAL)?;
            // SAFETY: NUL-terminated strings that outlive the call, and a
            // null data pointer.
            unit(unsafe {
                libc::syscall(
                    libc::SYS_mount,
                    source.as_ptr(),
                    target.as_ptr(),
                    fstype.as_ptr(),
                    flags,
                    std::ptr::null::<libc::c_void>(),
                )
            })
        }

        fn umount2(&mut self, target: &str, flags: i32) -> Result<(), i32> {
            let target = cstr(target)?;
            // SAFETY: a NUL-terminated string that outlives the call.
            unit(unsafe { libc::syscall(libc::SYS_umount2, target.as_ptr(), c_long::from(flags)) })
        }

        fn pivot_root(&mut self, new_root: &str, put_old: &str) -> Result<(), i32> {
            let (new_root, put_old) = (cstr(new_root)?, cstr(put_old)?);
            // SAFETY: NUL-terminated strings that outlive the call.
            unit(unsafe { libc::syscall(libc::SYS_pivot_root, new_root.as_ptr(), put_old.as_ptr()) })
        }

        fn fsopen(&mut self, fstype: &str, flags: u32) -> Result<OwnedFd, i32> {
            let fstype = cstr(fstype)?;
            // SAFETY: a NUL-terminated string that outlives the call; a
            // returned descriptor is owned by `fd`.
            fd(unsafe { libc::syscall(libc::SYS_fsopen, fstype.as_ptr(), c_long::from(flags)) })
        }

        fn fsconfig(&mut self, fd: i32, cmd: u32, key: &str) -> Result<(), i32> {
            let key = cstr(key)?;
            // SAFETY: a NUL-terminated key that outlives the call, a null
            // value pointer and integer arguments.
            unit(unsafe {
                libc::syscall(
                    libc::SYS_fsconfig,
                    c_long::from(fd),
                    c_long::from(cmd),
                    key.as_ptr(),
                    std::ptr::null::<libc::c_void>(),
                    0 as c_long,
                )
            })
        }

        fn fsmount(&mut self, fd: i32, flags: u32, attr_flags: u32) -> Result<OwnedFd, i32> {
            // SAFETY: integer arguments only; a returned descriptor is owned
            // by `fd`.
            self::fd(unsafe {
                libc::syscall(
                    libc::SYS_fsmount,
                    c_long::from(fd),
                    c_long::from(flags),
                    c_long::from(attr_flags),
                )
            })
        }

        fn fspick(&mut self, dfd: i32, path: &str, flags: u32) -> Result<OwnedFd, i32> {
            let path = cstr(path)?;
            // SAFETY: a NUL-terminated path that outlives the call; a
            // returned descriptor is owned by `fd`.
            fd(unsafe { libc::syscall(libc::SYS_fspick, c_long::from(dfd), path.as_ptr(), c_long::from(flags)) })
        }

        fn move_mount(
            &mut self,
            from_dfd: i32,
            from_path: &str,
            to_dfd: i32,
            to_path: &str,
            flags: u32,
        ) -> Result<(), i32> {
            let (from_path, to_path) = (cstr(from_path)?, cstr(to_path)?);
            // SAFETY: NUL-terminated paths that outlive the call and integer
            // arguments.
            unit(unsafe {
                libc::syscall(
                    libc::SYS_move_mount,
                    c_long::from(from_dfd),
                    from_path.as_ptr(),
                    c_long::from(to_dfd),
                    to_path.as_ptr(),
                    c_long::from(flags),
                )
            })
        }

        fn open_tree(&mut self, dfd: i32, path: &str, flags: u32) -> Result<OwnedFd, i32> {
            let path = cstr(path)?;
            // SAFETY: a NUL-terminated path that outlives the call; a
            // returned descriptor is owned by `fd`.
            fd(unsafe {
                libc::syscall(
                    libc::SYS_open_tree,
                    c_long::from(dfd),
                    path.as_ptr(),
                    c_long::from(flags),
                )
            })
        }

        fn mount_setattr(&mut self, dfd: i32, path: &str, flags: u32) -> Result<(), i32> {
            let path = cstr(path)?;
            // SAFETY: a NUL-terminated path that outlives the call and a
            // null attribute structure of size 0, which the kernel does not
            // read.
            unit(unsafe {
                libc::syscall(
                    libc::SYS_mount_setattr,
                    c_long::from(dfd),
                    path.as_ptr(),
                    c_long::from(flags),
                    std::ptr::null::<libc::c_void>(),
                    0 as libc::size_t,
                )
            })
        }

        fn keyctl(&mut self, op: u32) -> Result<(), i32> {
            // SAFETY: integer arguments only.
            unit(unsafe {
                libc::syscall(
                    libc::SYS_keyctl,
                    c_long::from(op),
                    0 as c_long,
                    0 as c_long,
                    0 as c_long,
                    0 as c_long,
                )
            })
        }

        fn ptrace_attach_self(&mut self) -> Result<(), i32> {
            // SAFETY: integer arguments only; the kernel refuses to attach a
            // process to its own thread group.
            unit(unsafe {
                libc::syscall(
                    libc::SYS_ptrace,
                    c_long::from(libc::PTRACE_ATTACH),
                    pid(),
                    0 as c_long,
                    0 as c_long,
                )
            })
        }

        fn process_vm_readv_self(&mut self) -> Result<(), i32> {
            // SAFETY: null vectors of length 0; nothing is read or written.
            unit(unsafe {
                libc::syscall(
                    libc::SYS_process_vm_readv,
                    pid(),
                    std::ptr::null::<libc::iovec>(),
                    0 as c_long,
                    std::ptr::null::<libc::iovec>(),
                    0 as c_long,
                    0 as c_long,
                )
            })
        }

        fn process_vm_writev_self(&mut self) -> Result<(), i32> {
            // SAFETY: null vectors of length 0; nothing is read or written.
            unit(unsafe {
                libc::syscall(
                    libc::SYS_process_vm_writev,
                    pid(),
                    std::ptr::null::<libc::iovec>(),
                    0 as c_long,
                    std::ptr::null::<libc::iovec>(),
                    0 as c_long,
                    0 as c_long,
                )
            })
        }

        fn open_by_handle_at_null(&mut self, mount_fd: i32, flags: u32) -> Result<OwnedFd, i32> {
            // SAFETY: an invalid descriptor and a null handle; the kernel
            // refuses before it would read the handle. A returned descriptor
            // is owned by `fd`.
            fd(unsafe {
                libc::syscall(
                    libc::SYS_open_by_handle_at,
                    c_long::from(mount_fd),
                    std::ptr::null::<libc::c_void>(),
                    c_long::from(flags),
                )
            })
        }
    }
}

#[cfg(test)]
#[allow(clippy::indexing_slicing)]
pub(crate) mod tests {
    use super::*;
    use std::cell::Cell;
    use std::collections::BTreeMap;
    use std::rc::Rc;

    /// The A2.2.5 lines a container under `prx-bench.json` must print.
    pub const REQUIRED_NS_LINES: [&str; 22] = [
        "thread_spawn=ok",
        "process_spawn_errno=2",
        "clone_control_errno=22",
        "clone_new_errnos=38,38,38,38,38,38,38",
        "clone3_errno=38",
        "unshare_userns_errno=38",
        "setns_errno=38",
        "mount_tmpfs_errno=38",
        "umount2_errno=38",
        "pivot_root_errno=38",
        "fsopen_errno=38",
        "fsconfig_errno=38",
        "fsmount_errno=38",
        "fspick_errno=38",
        "move_mount_errno=38",
        "open_tree_errno=38",
        "mount_setattr_errno=38",
        "keyctl_errno=38",
        "ptrace_errno=38",
        "process_vm_readv_errno=38",
        "process_vm_writev_errno=38",
        "open_by_handle_at_errno=38",
    ];

    /// A descriptor of the fake kernel; counts open descriptors.
    pub struct FakeFd(Rc<Cell<usize>>);

    impl Drop for FakeFd {
        fn drop(&mut self) {
            self.0.set(self.0.get() - 1);
        }
    }

    /// A fake kernel. Results are keyed by probe name (`clone` by
    /// `clone <flags>`); `Ok(v)` is the raw return value.
    pub struct FakeNs {
        pub calls: Vec<String>,
        pub open: Rc<Cell<usize>>,
        pub results: BTreeMap<String, Result<i64, i32>>,
    }

    impl FakeNs {
        fn with(results: &[(&str, Result<i64, i32>)]) -> Self {
            Self {
                calls: Vec::new(),
                open: Rc::new(Cell::new(0)),
                results: results.iter().map(|(k, v)| ((*k).to_owned(), *v)).collect(),
            }
        }

        /// The harness container under `prx-bench.json`.
        pub fn harness() -> Self {
            let mut f = Self::with(&[("thread_spawn", Ok(0)), ("process_spawn", Err(2))]);
            f.results.insert(format!("clone {CLONE_THREAD:#x}"), Err(22));
            for bit in CLONE_NEW_ORDER {
                f.results.insert(format!("clone {:#x}", bit | CLONE_THREAD), Err(38));
            }
            f
        }

        /// A kernel without the S6 and S7 rules: the informative column of
        /// the A2.2.5 table (`default` profile).
        pub fn unfiltered() -> Self {
            let mut f = Self::with(&[
                ("thread_spawn", Ok(0)),
                ("process_spawn", Err(2)),
                ("clone3", Err(22)),
                ("unshare", Err(22)),
                ("setns", Err(9)),
                ("mount", Err(2)),
                ("umount2", Err(2)),
                ("pivot_root", Err(1)),
                ("fsopen", Err(1)),
                ("fsconfig", Err(9)),
                ("fsmount", Err(9)),
                ("fspick", Err(2)),
                ("move_mount", Err(2)),
                ("open_tree", Err(2)),
                ("mount_setattr", Err(22)),
                ("keyctl", Err(95)),
                ("ptrace", Err(1)),
                ("process_vm_readv", Ok(0)),
                ("process_vm_writev", Ok(0)),
                ("open_by_handle_at", Err(1)),
            ]);
            f.results.insert(format!("clone {CLONE_THREAD:#x}"), Err(22));
            for bit in CLONE_NEW_ORDER {
                f.results.insert(format!("clone {:#x}", bit | CLONE_THREAD), Err(22));
            }
            f
        }

        /// Records the call; the configured result, 38 by default.
        fn call(&mut self, key: &str, record: String) -> Result<i64, i32> {
            self.calls.push(record);
            self.results.get(key).copied().unwrap_or(Err(38))
        }

        fn unit(&mut self, key: &str, record: String) -> Result<(), i32> {
            self.call(key, record).map(drop)
        }

        fn fd(&mut self, key: &str, record: String) -> Result<FakeFd, i32> {
            self.call(key, record)?;
            self.open.set(self.open.get() + 1);
            Ok(FakeFd(Rc::clone(&self.open)))
        }
    }

    impl NsSys for FakeNs {
        type Fd = FakeFd;

        fn thread_spawn(&mut self) -> Result<(), i32> {
            self.unit("thread_spawn", "thread_spawn".into())
        }
        fn process_spawn(&mut self, path: &str) -> Result<(), i32> {
            self.unit("process_spawn", format!("process_spawn {path}"))
        }
        fn clone_raw(&mut self, flags: u64) -> Result<i64, i32> {
            let k = format!("clone {flags:#x}");
            self.call(&k, k.clone())
        }
        fn clone3_null(&mut self) -> Result<i64, i32> {
            self.call("clone3", "clone3 NULL 0".into())
        }
        fn exit_child(&mut self) {
            self.calls.push("exit_child".into());
        }
        fn reap(&mut self, pid: i64) {
            self.calls.push(format!("reap {pid}"));
        }
        fn unshare(&mut self, flags: u64) -> Result<(), i32> {
            self.unit("unshare", format!("unshare {flags:#x}"))
        }
        fn setns(&mut self, fd: i32, nstype: i32) -> Result<(), i32> {
            self.unit("setns", format!("setns {fd} {nstype}"))
        }
        fn mount(&mut self, source: &str, target: &str, fstype: &str, flags: u64) -> Result<(), i32> {
            self.unit("mount", format!("mount {source} {target} {fstype} {flags} NULL"))
        }
        fn umount2(&mut self, target: &str, flags: i32) -> Result<(), i32> {
            self.unit("umount2", format!("umount2 {target} {flags}"))
        }
        fn pivot_root(&mut self, new_root: &str, put_old: &str) -> Result<(), i32> {
            self.unit("pivot_root", format!("pivot_root {new_root} {put_old}"))
        }
        fn fsopen(&mut self, fstype: &str, flags: u32) -> Result<FakeFd, i32> {
            self.fd("fsopen", format!("fsopen {fstype} {flags:#x}"))
        }
        fn fsconfig(&mut self, fd: i32, cmd: u32, key: &str) -> Result<(), i32> {
            self.unit("fsconfig", format!("fsconfig {fd} {cmd} {key} NULL 0"))
        }
        fn fsmount(&mut self, fd: i32, flags: u32, attr_flags: u32) -> Result<FakeFd, i32> {
            self.fd("fsmount", format!("fsmount {fd} {flags:#x} {attr_flags}"))
        }
        fn fspick(&mut self, dfd: i32, path: &str, flags: u32) -> Result<FakeFd, i32> {
            self.fd("fspick", format!("fspick {dfd} {path} {flags:#x}"))
        }
        fn move_mount(
            &mut self,
            from_dfd: i32,
            from_path: &str,
            to_dfd: i32,
            to_path: &str,
            flags: u32,
        ) -> Result<(), i32> {
            self.unit(
                "move_mount",
                format!("move_mount {from_dfd} {from_path} {to_dfd} {to_path} {flags}"),
            )
        }
        fn open_tree(&mut self, dfd: i32, path: &str, flags: u32) -> Result<FakeFd, i32> {
            self.fd("open_tree", format!("open_tree {dfd} {path} {flags:#x}"))
        }
        fn mount_setattr(&mut self, dfd: i32, path: &str, flags: u32) -> Result<(), i32> {
            self.unit(
                "mount_setattr",
                format!("mount_setattr {dfd} '{path}' {flags:#x} NULL 0"),
            )
        }
        fn keyctl(&mut self, op: u32) -> Result<(), i32> {
            self.unit("keyctl", format!("keyctl {op:#x} 0 0 0 0"))
        }
        fn ptrace_attach_self(&mut self) -> Result<(), i32> {
            self.unit("ptrace", "ptrace PTRACE_ATTACH getpid 0 0".into())
        }
        fn process_vm_readv_self(&mut self) -> Result<(), i32> {
            self.unit("process_vm_readv", "process_vm_readv getpid NULL 0 NULL 0 0".into())
        }
        fn process_vm_writev_self(&mut self) -> Result<(), i32> {
            self.unit("process_vm_writev", "process_vm_writev getpid NULL 0 NULL 0 0".into())
        }
        fn open_by_handle_at_null(&mut self, mount_fd: i32, flags: u32) -> Result<FakeFd, i32> {
            self.fd(
                "open_by_handle_at",
                format!("open_by_handle_at {mount_fd} NULL {flags}"),
            )
        }
    }

    fn rendered(n: &NsObserved) -> Vec<String> {
        ns_lines(n).iter().map(|l| format!("{}={}", l.key, l.value)).collect()
    }

    #[test]
    fn ns_probe_uses_exact_syscalls_and_arguments() {
        let mut k = FakeNs::harness();
        let n = probe_ns(&mut k);
        assert_eq!(
            k.calls,
            [
                "thread_spawn",
                "process_spawn /nonexistent/prx-bench-selfcheck",
                "clone 0x10000",
                "clone 0x30000",
                "clone 0x2010000",
                "clone 0x4010000",
                "clone 0x8010000",
                "clone 0x10010000",
                "clone 0x20010000",
                "clone 0x40010000",
                "clone3 NULL 0",
                "unshare 0x10008000",
                "setns -1 0",
                "mount prx-bench-selfcheck /nonexistent/prx-bench-selfcheck tmpfs 0 NULL",
                "umount2 /nonexistent/prx-bench-selfcheck 0",
                "pivot_root /nonexistent/prx-bench-selfcheck /nonexistent/prx-bench-selfcheck",
                "fsopen tmpfs 0x1",
                "fsconfig -1 0 ro NULL 0",
                "fsmount -1 0x1 0",
                "fspick -1 /nonexistent/prx-bench-selfcheck 0x1",
                "move_mount -1 /nonexistent/prx-bench-selfcheck -1 /nonexistent/prx-bench-selfcheck 0",
                "open_tree -1 /nonexistent/prx-bench-selfcheck 0x80001",
                "mount_setattr -1 '' 0x1000 NULL 0",
                "keyctl 0x7fffffff 0 0 0 0",
                "ptrace PTRACE_ATTACH getpid 0 0",
                "process_vm_readv getpid NULL 0 NULL 0 0",
                "process_vm_writev getpid NULL 0 NULL 0 0",
                "open_by_handle_at -1 NULL 0",
            ]
        );
        assert_eq!(k.open.get(), 0);
        assert_eq!(rendered(&n), REQUIRED_NS_LINES);
    }

    #[test]
    fn ns_probe_closes_descriptors_and_reaps_children() {
        let mut k = FakeNs::harness();
        for p in ["fsopen", "fsmount", "fspick", "open_tree", "open_by_handle_at"] {
            k.results.insert(p.to_owned(), Ok(7));
        }
        // The control clone returns a child pid, one namespace clone returns
        // 0 (this is the child), and clone3 returns a pid.
        k.results.insert(format!("clone {CLONE_THREAD:#x}"), Ok(4242));
        k.results
            .insert(format!("clone {:#x}", CLONE_NEWUSER | CLONE_THREAD), Ok(0));
        k.results.insert("clone3".to_owned(), Ok(4343));
        let n = probe_ns(&mut k);
        assert_eq!(k.open.get(), 0, "every returned descriptor is closed");
        let after = |call: &str| {
            let i = k.calls.iter().position(|c| c == call).unwrap();
            k.calls[i + 1].clone()
        };
        assert_eq!(after("clone 0x10000"), "reap 4242");
        assert_eq!(after("clone 0x10010000"), "exit_child");
        assert_eq!(after("clone3 NULL 0"), "reap 4343");
        assert_eq!(k.calls.iter().filter(|c| c.starts_with("reap")).count(), 2);
        assert_eq!(k.calls.iter().filter(|c| *c == "exit_child").count(), 1);
        assert_eq!(n.clone_control, Call::Ok);
        assert_eq!(n.clone_new[4], Call::Ok);
        assert_eq!(n.fsopen, Call::Ok);
        let lines = rendered(&n);
        assert!(lines.contains(&"clone_control_errno=none".to_owned()));
        assert!(lines.contains(&"clone_new_errnos=38,38,38,38,none,38,38".to_owned()));
        assert!(lines.contains(&"open_by_handle_at_errno=none".to_owned()));
    }

    #[test]
    fn clone_new_errnos_order_is_fixed() {
        assert_eq!(
            CLONE_NEW_ORDER,
            [
                0x0002_0000,
                0x0200_0000,
                0x0400_0000,
                0x0800_0000,
                0x1000_0000,
                0x2000_0000,
                0x4000_0000
            ]
        );
        assert_eq!(CLONE_NEW_ORDER.iter().fold(0, |a, b| a | b), CLONE_NS_MASK);
        assert_eq!(CLONE_NS_MASK, 0x7E02_0000);
        // Each position of the line is the bit at that position.
        for (i, bit) in CLONE_NEW_ORDER.iter().enumerate() {
            let mut k = FakeNs::harness();
            k.results.insert(format!("clone {:#x}", bit | CLONE_THREAD), Err(22));
            let n = probe_ns(&mut k);
            let mut want = ["38"; 7];
            want[i] = "22";
            assert!(
                rendered(&n).contains(&format!("clone_new_errnos={}", want.join(","))),
                "{i}"
            );
        }
    }

    #[test]
    fn unfiltered_kernel_gives_the_informative_values() {
        let n = probe_ns(&mut FakeNs::unfiltered());
        let lines = rendered(&n);
        for l in [
            "clone_new_errnos=22,22,22,22,22,22,22",
            "clone3_errno=22",
            "setns_errno=9",
            "keyctl_errno=95",
            "process_vm_readv_errno=none",
        ] {
            assert!(lines.contains(&l.to_owned()), "{l}");
        }
        // The two controls hold with or without the rules.
        assert_eq!(lines[0], "thread_spawn=ok");
        assert_eq!(lines[2], "clone_control_errno=22");
    }
}
