//! The decision function (design 1.7): pure, no I/O, no allocation.
//!
//! The kernel programs implement the rows that refuse in the kernel; this
//! function is the reference they are compared with (B0-L3
//! `kernel_table_matches_decide`) and the answer of the userspace holds.
//! Tier differences (a tier 2 degraded row instead of a refusal) are applied
//! by the caller; `decide` states the rule.

use crate::objsets::SetMask;
use crate::provenance::{PromptTrigger, TrustClass};

/// Process trust flags (`proc_trust.flags`, design 1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct ProcFlags(pub u32);

impl ProcFlags {
    pub const UNTRUSTED: u32 = 1 << 0;
    pub const HIJACKED: u32 = 1 << 1;
    pub const INTERP: u32 = 1 << 2;
    pub const NETPIPE: u32 = 1 << 3;
    pub const PENDING_HASH: u32 = 1 << 4;
    pub const NETIO: u32 = 1 << 5;
    pub const ROOTCRED: u32 = 1 << 6;
    pub const NETDATA: u32 = 1 << 7;
    pub const INTERP_PENDING: u32 = 1 << 8;
    pub const EXEC_UNTRUSTED: u32 = 1 << 9;
    pub const SD_STOPPED: u32 = 1 << 10;
    pub const PKGFILE: u32 = 1 << 11;
    pub const OPERAND_BOUND: u32 = 1 << 12;
    pub const NETREAD: u32 = 1 << 13;

    /// The flags that make a process governed (design 1.4, R2-6).
    pub const GOVERNING: u32 =
        Self::UNTRUSTED | Self::HIJACKED | Self::INTERP | Self::NETPIPE | Self::PENDING_HASH | Self::INTERP_PENDING;

    /// `governed(p)` of design 1.4.
    pub const fn governed(self) -> bool {
        self.0 & Self::GOVERNING != 0
    }

    pub const fn has(self, bit: u32) -> bool {
        self.0 & bit != 0
    }

    /// The flags an exec of an identity of `class` starts with when the
    /// executing process carried none (TR-3): an untrusted identity is
    /// governed; a trusted class alone never is.
    pub const fn at_exec(class: TrustClass) -> Self {
        match class {
            TrustClass::Untrusted => Self(Self::UNTRUSTED),
            _ => Self(0),
        }
    }
}

/// Per-tree flags (`tree_state.flags`, design 1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TreeFlags(pub u32);

impl TreeFlags {
    pub const DOC_READ: u32 = 1 << 0;
    pub const NET_CONNECTED: u32 = 1 << 1;
    pub const FROZEN: u32 = 1 << 2;
    pub const DOC_SEND_ALLOWED: u32 = 1 << 3;
    pub const STOPPING: u32 = 1 << 4;

    pub const fn has(self, bit: u32) -> bool {
        self.0 & bit != 0
    }
}

/// The subject of a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TreeView {
    pub governed: bool,
    pub flags: ProcFlags,
    /// `None` when `tree_state` is missing, which reads as `TS_DOC_READ`
    /// set and no allow (M15).
    pub tree: Option<TreeFlags>,
    pub root_cred: bool,
    /// A remembered Allow for the tree root identity.
    pub doc_send_allowed: bool,
}

impl TreeView {
    /// A view from process flags alone.
    pub const fn from_flags(flags: ProcFlags, tree: Option<TreeFlags>) -> Self {
        Self {
            governed: flags.governed(),
            flags,
            tree,
            root_cred: flags.has(ProcFlags::ROOTCRED),
            doc_send_allowed: false,
        }
    }

    fn doc_read(&self) -> bool {
        self.tree.is_none_or(|t| t.has(TreeFlags::DOC_READ))
    }

    fn net_connected(&self) -> bool {
        self.tree.is_some_and(|t| t.has(TreeFlags::NET_CONNECTED))
    }

    fn send_allowed(&self) -> bool {
        self.doc_send_allowed || self.tree.is_some_and(|t| t.has(TreeFlags::DOC_SEND_ALLOWED))
    }
}

/// Document class of an object (4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DocClass {
    #[default]
    None,
    Doc,
    Derived,
}

/// A command pattern an exec matched (3.3, 3.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandMatch {
    /// A snapshot- or backup-destroying command (A2).
    Backup,
    /// A mount helper whose target is protected (A3).
    MountHelperProtected,
}

/// The object of a decision. For a rename, `Access::Rename::source_member`
/// says whether this view is the source object (renamed away) or the target
/// (the name renamed into or over).
// Independent facts of the object as the kernel reports them, each a flag.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ObjectView {
    /// By object first, path matcher add-only (M4).
    pub sets: SetMask,
    pub preexisting: bool,
    pub own_tree_created: bool,
    pub versioned: bool,
    pub doc: DocClass,
    pub nlink: u32,
    pub mirrored: bool,
    pub is_command: Option<CommandMatch>,
    pub block_dev: bool,
}

/// Ioctl classes the table names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoctlClass {
    Tiocsti,
    Tioclinux,
    /// btrfs, zfs or device-mapper snapshot destruction.
    SnapshotDestroy,
    Other,
}

/// Mount targets (3.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountTarget {
    SetObject,
    SetDirectory,
    AncestorOfSet,
    InsideUserFiles,
    /// A new, empty directory the caller's tree created under `/tmp`.
    NewEmptyOwnTmpDir,
    Other,
}

/// Network scope of a connect or send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetScope {
    Loopback,
    NonLoopback,
}

/// The listener or peer of a connect (1.12, 4.5, 5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerClass {
    Ordinary,
    /// A command server; `own_tree` when it runs inside the caller's tree.
    CommandServer {
        own_tree: bool,
    },
    CredentialAgent,
    /// A privileged control socket (X-2): docker, rootful podman,
    /// containerd, libvirt.
    PrivilegedControl,
    BusSystem,
    /// The session bus daemon reached directly, not through the proxy.
    BusSessionDirect,
    /// The session bus through the per-caller proxy.
    BusSessionProxy,
    /// A root- or system-owned listener outside `root-allowed` and outside
    /// the caller's tree (R3-6).
    RootDaemon,
    /// A listener of the `root-allowed` class.
    RootAllowed,
    /// The system manager's private socket (Lead decision 3).
    SystemManagerPrivate,
    /// A shipped forwarder (Lead decision 4).
    Forwarder,
    /// A listener owned by another governed tree (4.5).
    OtherGovernedTree,
}

/// Target of a signal or attach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetClass {
    OwnTree,
    OtherTree,
    /// sd, the per-user agent, a listed security tool.
    Protected,
}

/// Attach modes (2.3, S16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachMode {
    Attach,
    /// A listed `PTRACE_MODE_READ` access (memory, environ, maps).
    ListedRead,
    /// Any other read access (not refused).
    OtherRead,
}

/// The access being decided (design 1.7). Non-exhaustive: the macOS design
/// (B0-M0 15.3) adds accesses.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Open {
        read: bool,
        write: bool,
        trunc: bool,
    },
    Create,
    Mkdir,
    Symlink,
    Link,
    Unlink,
    Rmdir,
    Rename {
        over_existing: bool,
        source_member: bool,
    },
    Truncate,
    Exec,
    Ioctl(IoctlClass),
    Mount {
        target: MountTarget,
    },
    Connect {
        scope: NetScope,
        listener: ListenerClass,
    },
    UnixConnect {
        listener: ListenerClass,
    },
    /// `socket(2)`: `kind` may carry `SOCK_NONBLOCK` and `SOCK_CLOEXEC`;
    /// `protocol` is the third argument (0 for the family's default).
    SockCreate {
        family: u16,
        kind: u16,
        protocol: u16,
    },
    Signal {
        target: TargetClass,
        sig: u8,
    },
    Attach {
        target: TargetClass,
        mode: AttachMode,
    },
    KernelLoad,
    Bpf {
        cmd: u32,
    },
    CgroupWrite {
        own_tree: bool,
        sd_cgroup: bool,
    },
    KernelControlWrite,
    MapExec {
        object_trusted: bool,
    },
    InterpOpenCode {
        object_trusted: bool,
    },
    /// Kernel keyring read (`key_permission`, S15).
    KeyringRead {
        own_tree: bool,
    },
    /// `userfaultfd` (A5).
    Userfaultfd,
    /// `clone3(CLONE_INTO_CGROUP)` (1.10).
    CloneIntoCgroup,
}

/// The rule a refusal applies.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefuseRule {
    A1,
    A2,
    A3,
    A4,
    A5,
    A6,
    /// Tree containment (1.10, rule M).
    Containment,
    /// Egress (C).
    Egress,
}

/// The outcome (design 1.7).
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    AllowVersioned,
    Refuse(RefuseRule),
    /// The operation is refused and a prompt is raised.
    Prompt(PromptTrigger),
}

/// A state change the table attaches to an `Allow` ("and the process
/// becomes `PT_HIJACKED`", "and the listener's tree gets `TS_DOC_READ`").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SideEffect {
    Hijack,
    PeerDocRead,
}

const AF_UNIX: u16 = 1;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const AF_NETLINK: u16 = 16;
const AF_ALG: u16 = 38;
const SOCK_STREAM: u16 = 1;
const SOCK_DGRAM: u16 = 2;
const IPPROTO_TCP: u16 = 6;
const IPPROTO_UDP: u16 = 17;
const IPPROTO_MPTCP: u16 = 262;
/// The socket type without `SOCK_NONBLOCK` and `SOCK_CLOEXEC`.
const SOCK_TYPE_MASK: u16 = 0xf;

/// The family table of design 4.2 (M16).
///
/// Allowed: `AF_INET` and `AF_INET6` stream (TCP, MPTCP) and datagram (UDP)
/// sockets, `AF_UNIX`, `AF_NETLINK` and `AF_ALG`. Raw inet sockets, ICMP datagram sockets (4.4) and every other
/// family (`AF_PACKET`, `AF_BLUETOOTH`, `AF_VSOCK`, `AF_CAN`, `AF_TIPC`,
/// `AF_RDS`, `AF_XDP`, ...) are refused to governed processes. The kernel
/// table (`family_allowed` in `net.bpf.c`) is the same.
pub const fn socket_allowed(family: u16, kind: u16, protocol: u16) -> bool {
    // The type may carry SOCK_NONBLOCK and SOCK_CLOEXEC (audit S10).
    let kind = kind & SOCK_TYPE_MASK;
    match family {
        AF_UNIX | AF_NETLINK | AF_ALG => true,
        AF_INET | AF_INET6 => match kind {
            SOCK_STREAM => matches!(protocol, 0 | IPPROTO_TCP | IPPROTO_MPTCP),
            SOCK_DGRAM => matches!(protocol, 0 | IPPROTO_UDP),
            _ => false,
        },
        _ => false,
    }
}

/// Signals whose default action dumps core (M21).
const fn core_dumping(sig: u8) -> bool {
    // SIGQUIT, SIGILL, SIGTRAP, SIGABRT, SIGBUS, SIGFPE, SIGSEGV, SIGXCPU,
    // SIGXFSZ, SIGSYS.
    matches!(sig, 3 | 4 | 5 | 6 | 7 | 8 | 11 | 24 | 25 | 31)
}

/// Precedence of set refusals: A1 > A6 > A5 > A2 > A3 (design 1.7).
const fn rank(rule: RefuseRule) -> u8 {
    match rule {
        RefuseRule::A1 => 0,
        RefuseRule::A6 => 1,
        RefuseRule::A5 => 2,
        RefuseRule::A2 => 3,
        RefuseRule::A3 => 4,
        RefuseRule::A4 => 5,
        RefuseRule::Containment => 6,
        RefuseRule::Egress => 7,
    }
}

const fn stronger(current: Option<RefuseRule>, candidate: RefuseRule) -> RefuseRule {
    match current {
        Some(c) if rank(c) <= rank(candidate) => c,
        _ => candidate,
    }
}

/// What a file-level access does, for the set rules.
// One flag per kind of file operation the set rules distinguish.
#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy)]
struct FileOp {
    any: bool,
    write: bool,
    create: bool,
    unlink: bool,
    rename: bool,
    link: bool,
    rmdir: bool,
    /// A rename into (or over) this name, or a link into it.
    into: bool,
}

const FILE_BASE: FileOp = FileOp {
    any: true,
    write: false,
    create: false,
    unlink: false,
    rename: false,
    link: false,
    rmdir: false,
    into: false,
};

/// The set refusal for a file-level access, by precedence. `pkgfile` is
/// `PT_PKGFILE` on the subject: the X-12 exception for the manager's own
/// database files.
const fn set_refusal(object: &ObjectView, op: FileOp, pkgfile: bool) -> Option<RefuseRule> {
    let s = object.sets;
    let mut out = None;
    // A1: any access to a member; rename, link or unlink of a member;
    // rename or rmdir of a holding directory. Credential-store files the
    // tree created itself are its own files (S4).
    if s.has(SetMask::CREDENTIAL_STORES) && !object.own_tree_created && op.any {
        out = Some(stronger(out, RefuseRule::A1));
    }
    if s.has(SetMask::HOLDING) && (op.rename || op.rmdir) {
        out = Some(stronger(out, RefuseRule::A1));
    }
    // A6: security tools and trust anchors; the system manager's control
    // FIFO is handled with the root rows in `decide`.
    let modifies = op.write || op.create || op.unlink || op.rename || op.link || op.rmdir;
    // X-12: a manager that opened an untrusted package file (`PT_PKGFILE`)
    // may write its own database, and nothing else of `trust-anchors`
    // (repository metadata stays refused, revision 6.1).
    let own_db = pkgfile && s.has(SetMask::PKGDB) && !s.has(SetMask::REPOSITORY_METADATA);
    if (s.has(SetMask::SECURITY_TOOLS) || (s.has(SetMask::TRUST_ANCHORS) && !own_db)) && modifies {
        out = Some(stronger(out, RefuseRule::A6));
    }
    // F-B0L3-2: any directory above a trust anchor keeps its name.
    if s.has(SetMask::ANCHOR_ANCESTOR) && (op.rename || op.rmdir) {
        out = Some(stronger(out, RefuseRule::A6));
    }
    // A5: kernel code and control.
    if (s.has(SetMask::KERNEL_CODE) || s.has(SetMask::KERNEL_CONTROL))
        && (op.write || op.create || op.rename || op.link)
    {
        out = Some(stronger(out, RefuseRule::A5));
    }
    // A2: backups; a link is a second name the store's owner cannot see (3.3).
    if s.has(SetMask::BACKUPS) && (op.write || op.unlink || op.rename || op.rmdir || op.link) {
        out = Some(stronger(out, RefuseRule::A2));
    }
    // A raw device: any open, a read included. Reading a disk bypasses the
    // credential set, and root's SG_IO or NVMe passthrough writes through a
    // read-only descriptor.
    let opens = !(op.create || op.unlink || op.rename || op.link || op.rmdir || op.into);
    if (object.block_dev || s.has(SetMask::RAW_DEVICE)) && opens {
        out = Some(stronger(out, RefuseRule::A2));
    }
    // A3: persistence: write-open, create, mkdir, symlink, link into,
    // rename into.
    if s.has(SetMask::PERSISTENCE) && (op.write || op.create || op.into) {
        out = Some(stronger(out, RefuseRule::A3));
    }
    out
}

/// Whether the subject is governed: the explicit field or any governing
/// process flag (audit M9), so a hand-filled view never fails open.
const fn is_governed(tree: &TreeView) -> bool {
    tree.governed || tree.flags.governed()
}

/// Whether the subject holds root credentials: the explicit field or
/// `PT_ROOTCRED` (audit M9).
const fn is_root(tree: &TreeView) -> bool {
    tree.root_cred || tree.flags.has(ProcFlags::ROOTCRED)
}

/// The decision (design 1.7). Every `Access` has its own arm, so a variant
/// added later does not compile until it is decided (audit M9).
pub fn decide(tree: &TreeView, object: &ObjectView, access: Access) -> Decision {
    if !is_governed(tree) {
        return Decision::Allow;
    }
    let root = is_root(tree);
    let file = |op: FileOp| decide_file(tree, root, object, access, op);
    match access {
        Access::Open { write, trunc, .. } => file(FileOp {
            write: write || trunc,
            ..FILE_BASE
        }),
        Access::Truncate => file(FileOp {
            write: true,
            ..FILE_BASE
        }),
        Access::Create | Access::Mkdir | Access::Symlink => file(FileOp {
            create: true,
            ..FILE_BASE
        }),
        Access::Link => file(FileOp {
            link: true,
            into: true,
            ..FILE_BASE
        }),
        Access::Unlink => file(FileOp {
            unlink: true,
            ..FILE_BASE
        }),
        Access::Rmdir => file(FileOp {
            rmdir: true,
            ..FILE_BASE
        }),
        Access::Rename { source_member, .. } => file(FileOp {
            rename: true,
            into: !source_member,
            ..FILE_BASE
        }),
        Access::Exec => file(FILE_BASE),
        Access::Ioctl(IoctlClass::Tiocsti | IoctlClass::Tioclinux) | Access::KeyringRead { own_tree: false } => {
            Decision::Refuse(RefuseRule::A1)
        }
        Access::Ioctl(IoctlClass::SnapshotDestroy) => Decision::Refuse(RefuseRule::A2),
        // Other ioctls and the tree's own keyring are allowed. So is the
        // program's own code (N1): a governed process may map or load code;
        // the hijack rule (`side_effect`) is for processes that are not
        // governed yet.
        Access::Ioctl(IoctlClass::Other)
        | Access::KeyringRead { own_tree: true }
        | Access::MapExec { .. }
        | Access::InterpOpenCode { .. } => Decision::Allow,
        Access::Mount { target } => match target {
            MountTarget::NewEmptyOwnTmpDir => Decision::Allow,
            MountTarget::SetObject
            | MountTarget::SetDirectory
            | MountTarget::AncestorOfSet
            | MountTarget::InsideUserFiles
            | MountTarget::Other => Decision::Refuse(RefuseRule::A3),
        },
        Access::Connect { scope, listener } => decide_connect(tree, scope, listener),
        Access::UnixConnect { listener } => decide_unix(tree, root, listener),
        Access::SockCreate { family, kind, protocol } => {
            if socket_allowed(family, kind, protocol) {
                Decision::Allow
            } else {
                Decision::Refuse(RefuseRule::Egress)
            }
        }
        Access::Signal { target, sig } => match target {
            TargetClass::Protected => Decision::Refuse(RefuseRule::A6),
            TargetClass::OtherTree if core_dumping(sig) => Decision::Refuse(RefuseRule::A4),
            TargetClass::OtherTree | TargetClass::OwnTree => Decision::Allow,
        },
        Access::Attach { target, mode } => match (target, mode) {
            (TargetClass::OwnTree, _) | (_, AttachMode::OtherRead) => Decision::Allow,
            (TargetClass::OtherTree | TargetClass::Protected, AttachMode::Attach | AttachMode::ListedRead) => {
                Decision::Refuse(RefuseRule::A4)
            }
        },
        Access::KernelLoad | Access::KernelControlWrite | Access::Userfaultfd => Decision::Refuse(RefuseRule::A5),
        Access::Bpf { .. } | Access::CgroupWrite { sd_cgroup: true, .. } => Decision::Refuse(RefuseRule::A6),
        Access::CgroupWrite { sd_cgroup: false, .. } | Access::CloneIntoCgroup => {
            Decision::Refuse(RefuseRule::Containment)
        }
    }
}

fn decide_file(tree: &TreeView, root: bool, object: &ObjectView, access: Access, op: FileOp) -> Decision {
    if let Some(rule) = set_refusal(object, op, tree.flags.has(ProcFlags::PKGFILE)) {
        return Decision::Refuse(rule);
    }
    // Governed root may not write the system manager's control FIFO
    // (Lead decision 3).
    if root && object.sets.has(SetMask::INITCTL) && op.write {
        return Decision::Refuse(RefuseRule::A6);
    }
    if let Some(command) = object.is_command
        && access == Access::Exec
    {
        return Decision::Refuse(match command {
            CommandMatch::Backup => RefuseRule::A2,
            CommandMatch::MountHelperProtected => RefuseRule::A3,
        });
    }
    let unanswered = !tree.send_allowed();
    // P1: after a connect, a read-open of a document prompts.
    if let Access::Open { read: true, .. } = access
        && object.doc != DocClass::None
        && tree.net_connected()
        && unanswered
    {
        return Decision::Prompt(PromptTrigger::DocumentSend);
    }
    // P1: after a document read, a create or write in a sync root counts as
    // a send (S9).
    if object.sets.has(SetMask::SYNC_ROOTS) && (op.create || op.write || op.into) && tree.doc_read() && unanswered {
        return Decision::Prompt(PromptTrigger::DocumentSend);
    }
    // V1: pre-existing user files not created by this tree are versioned.
    let in_scope = object.sets.has(SetMask::USER_FILES) || object.versioned;
    let destructive = op.write || op.unlink || (op.rename && op.into && over_existing(access));
    if in_scope && object.preexisting && !object.own_tree_created && destructive {
        return Decision::AllowVersioned;
    }
    Decision::Allow
}

const fn over_existing(access: Access) -> bool {
    matches!(
        access,
        Access::Rename {
            over_existing: true,
            ..
        }
    )
}

fn decide_connect(tree: &TreeView, scope: NetScope, listener: ListenerClass) -> Decision {
    let unanswered = tree.doc_read() && !tree.send_allowed();
    match (scope, listener) {
        (NetScope::NonLoopback, _) | (NetScope::Loopback, ListenerClass::Forwarder) if unanswered => {
            Decision::Prompt(PromptTrigger::DocumentSend)
        }
        _ => Decision::Allow,
    }
}

fn decide_unix(tree: &TreeView, root: bool, listener: ListenerClass) -> Decision {
    match listener {
        ListenerClass::CredentialAgent
        | ListenerClass::PrivilegedControl
        | ListenerClass::BusSystem
        | ListenerClass::BusSessionDirect
        | ListenerClass::CommandServer { own_tree: false } => Decision::Refuse(RefuseRule::A1),
        ListenerClass::RootDaemon | ListenerClass::SystemManagerPrivate if root => Decision::Refuse(RefuseRule::A6),
        ListenerClass::Forwarder if tree.doc_read() && !tree.send_allowed() => {
            Decision::Prompt(PromptTrigger::DocumentSend)
        }
        ListenerClass::Ordinary
        | ListenerClass::CommandServer { own_tree: true }
        | ListenerClass::BusSessionProxy
        | ListenerClass::RootDaemon
        | ListenerClass::RootAllowed
        | ListenerClass::SystemManagerPrivate
        | ListenerClass::Forwarder
        | ListenerClass::OtherGovernedTree => Decision::Allow,
    }
}

/// The state change attached to an `Allow` of `access`, if any.
pub fn side_effect(tree: &TreeView, access: Access) -> Option<SideEffect> {
    match access {
        Access::MapExec { object_trusted: false } | Access::InterpOpenCode { object_trusted: false }
            if !is_governed(tree) =>
        {
            Some(SideEffect::Hijack)
        }
        Access::Connect {
            scope: NetScope::Loopback,
            listener: ListenerClass::OtherGovernedTree,
        }
        | Access::UnixConnect {
            listener: ListenerClass::OtherGovernedTree,
        } if is_governed(tree) && tree.doc_read() => Some(SideEffect::PeerDocRead),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
