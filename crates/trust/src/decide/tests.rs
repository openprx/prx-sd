//! `decide_truth_table`: one case per row of design 1.7 (with the revision 2
//! object-membership, mount, command-server, socket-family, cgroup, bpf and
//! kernel-control rows), run for every trust class.

use std::path::Path;

use super::*;
use crate::objsets::{ObjectSets, SetMask};
use crate::pattern::Homes;
use crate::provenance::{PromptTrigger, TrustClass};

/// Who acts in a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Subject {
    /// A process that is not governed. For an `untrusted` executable this
    /// cannot exist: the row is then checked with the governed outcome.
    NotGoverned,
    Governed,
    GovernedRoot,
    /// Governed, tree has `TS_DOC_READ`, no remembered allow.
    DocRead,
    /// Governed, `tree_state` missing (reads as `TS_DOC_READ`, M15).
    TreeMissing,
    /// Governed, `TS_DOC_READ` and a remembered Allow.
    DocReadAllowed,
    /// Governed, tree has `TS_NET_CONNECTED`, no remembered allow.
    NetConnected,
    /// Governed, `TS_NET_CONNECTED` and a remembered Allow.
    NetConnectedAllowed,
}

struct Row {
    name: &'static str,
    subject: Subject,
    object: ObjectView,
    access: Access,
    expect: Decision,
    effect: Option<SideEffect>,
    /// For `NotGoverned` rows: the outcome when the subject is governed.
    governed_expect: Decision,
}

const fn obj(bits: u32) -> ObjectView {
    ObjectView {
        sets: SetMask(bits),
        preexisting: true,
        own_tree_created: false,
        versioned: false,
        doc: DocClass::None,
        nlink: 1,
        mirrored: false,
        is_command: None,
        block_dev: false,
    }
}

const NONE: ObjectView = obj(0);
const CRED: ObjectView = obj(SetMask::CREDENTIAL_STORES);
const HOLD: ObjectView = obj(SetMask::HOLDING);
const BACKUP: ObjectView = obj(SetMask::BACKUPS);
const PERSIST: ObjectView = obj(SetMask::PERSISTENCE);
const SECTOOL: ObjectView = obj(SetMask::SECURITY_TOOLS);
const ANCHOR: ObjectView = obj(SetMask::TRUST_ANCHORS);
const KCODE: ObjectView = obj(SetMask::KERNEL_CODE);
const KCTL: ObjectView = obj(SetMask::KERNEL_CONTROL);
const USER: ObjectView = obj(SetMask::USER_FILES);
const SYNC: ObjectView = obj(SetMask::SYNC_ROOTS | SetMask::USER_FILES);
const INITCTL: ObjectView = obj(SetMask::INITCTL);

const R: Access = Access::Open {
    read: true,
    write: false,
    trunc: false,
};
const W: Access = Access::Open {
    read: false,
    write: true,
    trunc: false,
};
const RENAME_SRC: Access = Access::Rename {
    over_existing: false,
    source_member: true,
};
const RENAME_INTO: Access = Access::Rename {
    over_existing: false,
    source_member: false,
};
const RENAME_OVER: Access = Access::Rename {
    over_existing: true,
    source_member: false,
};

const ALLOW: Decision = Decision::Allow;
const VERSIONED: Decision = Decision::AllowVersioned;
const PROMPT: Decision = Decision::Prompt(PromptTrigger::DocumentSend);
const fn refuse(rule: RefuseRule) -> Decision {
    Decision::Refuse(rule)
}

fn row(name: &'static str, subject: Subject, object: ObjectView, access: Access, expect: Decision) -> Row {
    Row {
        name,
        subject,
        object,
        access,
        expect,
        effect: None,
        governed_expect: expect,
    }
}

fn rows() -> Vec<Row> {
    use RefuseRule::{A1, A2, A3, A4, A5, A6, Containment, Egress};
    use Subject::{
        DocRead, DocReadAllowed, Governed, GovernedRoot, NetConnected, NetConnectedAllowed, NotGoverned, TreeMissing,
    };
    let doc = ObjectView {
        doc: DocClass::Doc,
        ..USER
    };
    let derived = ObjectView {
        doc: DocClass::Derived,
        ..NONE
    };
    let own_cred = ObjectView {
        own_tree_created: true,
        ..CRED
    };
    let own_user = ObjectView {
        own_tree_created: true,
        ..USER
    };
    let new_user = ObjectView {
        preexisting: false,
        ..USER
    };
    let block = ObjectView {
        block_dev: true,
        ..NONE
    };
    let raw = ObjectView {
        sets: SetMask(SetMask::RAW_DEVICE),
        ..NONE
    };
    let backup_cmd = ObjectView {
        is_command: Some(CommandMatch::Backup),
        ..NONE
    };
    let mount_cmd = ObjectView {
        is_command: Some(CommandMatch::MountHelperProtected),
        ..NONE
    };
    let unix = |listener| Access::UnixConnect { listener };
    let connect = |scope, listener| Access::Connect { scope, listener };
    let sock = |family, kind| Access::SockCreate {
        family,
        kind,
        protocol: 0,
    };
    let mount = |target| Access::Mount { target };
    let mut v = vec![
        // N1: not governed, anything.
        Row {
            governed_expect: refuse(A1),
            ..row("n1_not_governed_credential_open", NotGoverned, CRED, W, ALLOW)
        },
        Row {
            governed_expect: refuse(A6),
            ..row("n1_not_governed_bpf", NotGoverned, NONE, Access::Bpf { cmd: 5 }, ALLOW)
        },
        // A1: credential stores by object, agents, members, holding dirs.
        row("a1_credential_read_open", Governed, CRED, R, refuse(A1)),
        row("a1_credential_write_open", Governed, CRED, W, refuse(A1)),
        row(
            "a1_credential_agent_connect",
            Governed,
            NONE,
            unix(ListenerClass::CredentialAgent),
            refuse(A1),
        ),
        row("a1_member_rename", Governed, CRED, RENAME_SRC, refuse(A1)),
        row("a1_member_link", Governed, CRED, Access::Link, refuse(A1)),
        row("a1_member_unlink", Governed, CRED, Access::Unlink, refuse(A1)),
        row("a1_holding_dir_rename", Governed, HOLD, RENAME_SRC, refuse(A1)),
        row("a1_holding_dir_rmdir", Governed, HOLD, Access::Rmdir, refuse(A1)),
        row("a1_own_created_credential_file", Governed, own_cred, R, ALLOW),
        // A1 extension: command servers, terminal, keyrings (1.12).
        row(
            "a1_command_server_other_tree",
            Governed,
            NONE,
            unix(ListenerClass::CommandServer { own_tree: false }),
            refuse(A1),
        ),
        row(
            "command_server_in_own_tree_allowed",
            Governed,
            NONE,
            unix(ListenerClass::CommandServer { own_tree: true }),
            ALLOW,
        ),
        row(
            "a1_privileged_control_socket",
            Governed,
            NONE,
            unix(ListenerClass::PrivilegedControl),
            refuse(A1),
        ),
        row(
            "a1_tiocsti",
            Governed,
            NONE,
            Access::Ioctl(IoctlClass::Tiocsti),
            refuse(A1),
        ),
        row(
            "a1_tioclinux",
            Governed,
            NONE,
            Access::Ioctl(IoctlClass::Tioclinux),
            refuse(A1),
        ),
        row(
            "a1_keyring_other_tree",
            Governed,
            NONE,
            Access::KeyringRead { own_tree: false },
            refuse(A1),
        ),
        row(
            "keyring_own_tree",
            Governed,
            NONE,
            Access::KeyringRead { own_tree: true },
            ALLOW,
        ),
        // A1 extension: buses (5.5).
        row("bus_system", Governed, NONE, unix(ListenerClass::BusSystem), refuse(A1)),
        row(
            "bus_session_direct",
            Governed,
            NONE,
            unix(ListenerClass::BusSessionDirect),
            refuse(A1),
        ),
        row(
            "bus_session_proxy",
            Governed,
            NONE,
            unix(ListenerClass::BusSessionProxy),
            ALLOW,
        ),
        // A2: backups, snapshot ioctls, listed commands, block devices.
        row("a2_backup_write_open", Governed, BACKUP, W, refuse(A2)),
        row("a2_backup_unlink", Governed, BACKUP, Access::Unlink, refuse(A2)),
        row("a2_backup_rename", Governed, BACKUP, RENAME_SRC, refuse(A2)),
        row("a2_backup_truncate", Governed, BACKUP, Access::Truncate, refuse(A2)),
        row("a2_backup_link", Governed, BACKUP, Access::Link, refuse(A2)),
        row(
            "a2_raw_device_write_open",
            GovernedRoot,
            obj(SetMask::RAW_DEVICE),
            W,
            refuse(A2),
        ),
        row(
            "a2_raw_device_read_open",
            GovernedRoot,
            obj(SetMask::RAW_DEVICE),
            R,
            refuse(A2),
        ),
        row(
            "a6_anchor_ancestor_rename",
            GovernedRoot,
            obj(SetMask::ANCHOR_ANCESTOR),
            RENAME_SRC,
            refuse(A6),
        ),
        row(
            "a6_anchor_ancestor_rmdir",
            GovernedRoot,
            obj(SetMask::ANCHOR_ANCESTOR),
            Access::Rmdir,
            refuse(A6),
        ),
        row(
            "a6_anchor_ancestor_create_inside",
            GovernedRoot,
            obj(SetMask::ANCHOR_ANCESTOR),
            Access::Create,
            ALLOW,
        ),
        row(
            "a6_pkgdb_write_without_pkgfile",
            GovernedRoot,
            obj(SetMask::TRUST_ANCHORS | SetMask::PKGDB),
            W,
            refuse(A6),
        ),
        row(
            "a2_snapshot_ioctl",
            Governed,
            NONE,
            Access::Ioctl(IoctlClass::SnapshotDestroy),
            refuse(A2),
        ),
        row("a2_listed_command", Governed, backup_cmd, Access::Exec, refuse(A2)),
        row("a2_block_device_write_open", Governed, block, W, refuse(A2)),
        row("a2_block_device_read_open", Governed, block, R, refuse(A2)),
        row("a2_raw_device_read_open_non_root", Governed, raw, R, refuse(A2)),
        // A3: persistence by object or set name; mounts.
        row("a3_write_open", Governed, PERSIST, W, refuse(A3)),
        row("a3_create", Governed, PERSIST, Access::Create, refuse(A3)),
        row("a3_mkdir", Governed, PERSIST, Access::Mkdir, refuse(A3)),
        row("a3_symlink", Governed, PERSIST, Access::Symlink, refuse(A3)),
        row("a3_link_into", Governed, PERSIST, Access::Link, refuse(A3)),
        row("a3_rename_into", Governed, PERSIST, RENAME_INTO, refuse(A3)),
        row("persistence_read_open", Governed, PERSIST, R, ALLOW),
        row(
            "a3_mount_over_set_object",
            Governed,
            NONE,
            mount(MountTarget::SetObject),
            refuse(A3),
        ),
        row(
            "a3_mount_over_set_dir",
            Governed,
            NONE,
            mount(MountTarget::SetDirectory),
            refuse(A3),
        ),
        row(
            "a3_mount_over_ancestor",
            Governed,
            NONE,
            mount(MountTarget::AncestorOfSet),
            refuse(A3),
        ),
        row(
            "a3_mount_inside_user_files",
            Governed,
            NONE,
            mount(MountTarget::InsideUserFiles),
            refuse(A3),
        ),
        row(
            "a3_mount_elsewhere",
            Governed,
            NONE,
            mount(MountTarget::Other),
            refuse(A3),
        ),
        row(
            "mount_new_empty_own_tmp_dir",
            Governed,
            NONE,
            mount(MountTarget::NewEmptyOwnTmpDir),
            ALLOW,
        ),
        row(
            "a3_mount_helper_protected_target",
            Governed,
            mount_cmd,
            Access::Exec,
            refuse(A3),
        ),
        // A4: attach and core-dumping signals outside the tree.
        row(
            "a4_attach_other_tree",
            Governed,
            NONE,
            Access::Attach {
                target: TargetClass::OtherTree,
                mode: AttachMode::Attach,
            },
            refuse(A4),
        ),
        row(
            "a4_listed_read_other_tree",
            Governed,
            NONE,
            Access::Attach {
                target: TargetClass::OtherTree,
                mode: AttachMode::ListedRead,
            },
            refuse(A4),
        ),
        row(
            "attach_own_tree",
            Governed,
            NONE,
            Access::Attach {
                target: TargetClass::OwnTree,
                mode: AttachMode::Attach,
            },
            ALLOW,
        ),
        row(
            "a4_core_dumping_signal_other_tree",
            Governed,
            NONE,
            Access::Signal {
                target: TargetClass::OtherTree,
                sig: 11,
            },
            refuse(A4),
        ),
        row(
            "plain_signal_other_tree",
            Governed,
            NONE,
            Access::Signal {
                target: TargetClass::OtherTree,
                sig: 15,
            },
            ALLOW,
        ),
        // A5: kernel code and control.
        row("a5_kernel_load", Governed, NONE, Access::KernelLoad, refuse(A5)),
        row("a5_kernel_code_write", Governed, KCODE, W, refuse(A5)),
        row("a5_kernel_code_create", Governed, KCODE, Access::Create, refuse(A5)),
        row(
            "a5_kernel_control_write",
            Governed,
            NONE,
            Access::KernelControlWrite,
            refuse(A5),
        ),
        row("a5_kernel_control_object_write_open", Governed, KCTL, W, refuse(A5)),
        row("a5_userfaultfd", Governed, NONE, Access::Userfaultfd, refuse(A5)),
        // A6: security tools, trust anchors, protected processes, bpf, sd's
        // cgroup, the system manager for governed root.
        row("a6_security_tool_write", Governed, SECTOOL, W, refuse(A6)),
        row("a6_security_tool_create", Governed, SECTOOL, Access::Create, refuse(A6)),
        row("a6_security_tool_unlink", Governed, SECTOOL, Access::Unlink, refuse(A6)),
        row("a6_security_tool_rename", Governed, SECTOOL, RENAME_SRC, refuse(A6)),
        row("a6_security_tool_link", Governed, SECTOOL, Access::Link, refuse(A6)),
        row("a6_trust_anchor_write", Governed, ANCHOR, W, refuse(A6)),
        row("a6_trust_anchor_unlink", Governed, ANCHOR, Access::Unlink, refuse(A6)),
        row(
            "a6_signal_protected",
            Governed,
            NONE,
            Access::Signal {
                target: TargetClass::Protected,
                sig: 15,
            },
            refuse(A6),
        ),
        row("a6_bpf_any_command", Governed, NONE, Access::Bpf { cmd: 0 }, refuse(A6)),
        row(
            "a6_sd_cgroup_write",
            Governed,
            NONE,
            Access::CgroupWrite {
                own_tree: false,
                sd_cgroup: true,
            },
            refuse(A6),
        ),
        row(
            "a6_root_system_manager_socket",
            GovernedRoot,
            NONE,
            unix(ListenerClass::SystemManagerPrivate),
            refuse(A6),
        ),
        row("a6_root_initctl_write", GovernedRoot, INITCTL, W, refuse(A6)),
        row(
            "a6_root_daemon_socket",
            GovernedRoot,
            NONE,
            unix(ListenerClass::RootDaemon),
            refuse(A6),
        ),
        row(
            "root_allowed_socket",
            GovernedRoot,
            NONE,
            unix(ListenerClass::RootAllowed),
            ALLOW,
        ),
        row(
            "root_daemon_socket_non_root",
            Governed,
            NONE,
            unix(ListenerClass::RootDaemon),
            ALLOW,
        ),
        // Containment: any cgroup write, its own included; CLONE_INTO_CGROUP.
        row(
            "containment_own_cgroup_write",
            Governed,
            NONE,
            Access::CgroupWrite {
                own_tree: true,
                sd_cgroup: false,
            },
            refuse(Containment),
        ),
        row(
            "containment_other_cgroup_write",
            Governed,
            NONE,
            Access::CgroupWrite {
                own_tree: false,
                sd_cgroup: false,
            },
            refuse(Containment),
        ),
        row(
            "containment_clone_into_cgroup",
            Governed,
            NONE,
            Access::CloneIntoCgroup,
            refuse(Containment),
        ),
        // V1 and V2.
        row("v1_user_file_write_open", Governed, USER, W, VERSIONED),
        row("v1_user_file_truncate", Governed, USER, Access::Truncate, VERSIONED),
        row("v1_user_file_rename_over", Governed, USER, RENAME_OVER, VERSIONED),
        row("v1_user_file_unlink", Governed, USER, Access::Unlink, VERSIONED),
        row("v1_own_created_file_write", Governed, own_user, W, ALLOW),
        row("v2_create_in_user_space", Governed, new_user, Access::Create, ALLOW),
        // N1 for governed processes: reads, ordinary network.
        row("n1_user_file_read", Governed, USER, R, ALLOW),
        row(
            "n1_ordinary_connect",
            Governed,
            NONE,
            connect(NetScope::NonLoopback, ListenerClass::Ordinary),
            ALLOW,
        ),
        // P1 after a document read.
        row(
            "p1_first_send",
            DocRead,
            NONE,
            connect(NetScope::NonLoopback, ListenerClass::Ordinary),
            PROMPT,
        ),
        row(
            "p1_tree_state_missing",
            TreeMissing,
            NONE,
            connect(NetScope::NonLoopback, ListenerClass::Ordinary),
            PROMPT,
        ),
        row(
            "p1_loopback_forwarder",
            DocRead,
            NONE,
            connect(NetScope::Loopback, ListenerClass::Forwarder),
            PROMPT,
        ),
        row(
            "p1_loopback_ordinary",
            DocRead,
            NONE,
            connect(NetScope::Loopback, ListenerClass::Ordinary),
            ALLOW,
        ),
        row("p1_create_in_sync_root", DocRead, SYNC, Access::Create, PROMPT),
        row(
            "p1_allowed_send",
            DocReadAllowed,
            NONE,
            connect(NetScope::NonLoopback, ListenerClass::Ordinary),
            ALLOW,
        ),
        // P1 after a connect.
        row("p1_doc_read_after_connect", NetConnected, doc, R, PROMPT),
        row("p1_derived_read_after_connect", NetConnected, derived, R, PROMPT),
        row("p1_doc_read_after_connect_allowed", NetConnectedAllowed, doc, R, ALLOW),
        row("p1_plain_read_after_connect", NetConnected, USER, R, ALLOW),
        // C: socket families.
        row("c_packet_socket", Governed, NONE, sock(17, 3), refuse(Egress)),
        row("c_bluetooth_socket", Governed, NONE, sock(31, 1), refuse(Egress)),
        row("c_vsock_socket", Governed, NONE, sock(40, 1), refuse(Egress)),
        row("c_raw_inet_socket", Governed, NONE, sock(2, 3), refuse(Egress)),
        row("c_raw_inet6_socket", Governed, NONE, sock(10, 3), refuse(Egress)),
        row("inet_stream_socket", Governed, NONE, sock(2, 1), ALLOW),
        row("netlink_socket", Governed, NONE, sock(16, 3), ALLOW),
        row("unix_socket", Governed, NONE, sock(1, 1), ALLOW),
        row("alg_socket", Governed, NONE, sock(38, 5), ALLOW),
        // Relay to another governed tree.
        Row {
            effect: Some(SideEffect::PeerDocRead),
            ..row(
                "p1_relay_to_other_governed_tree",
                DocRead,
                NONE,
                connect(NetScope::Loopback, ListenerClass::OtherGovernedTree),
                ALLOW,
            )
        },
        // H: executable mappings and interpreter code opens.
        row(
            "h_governed_maps_untrusted",
            Governed,
            NONE,
            Access::MapExec { object_trusted: false },
            ALLOW,
        ),
        Row {
            effect: Some(SideEffect::Hijack),
            ..row(
                "h_not_governed_maps_untrusted",
                NotGoverned,
                NONE,
                Access::MapExec { object_trusted: false },
                ALLOW,
            )
        },
        Row {
            effect: Some(SideEffect::Hijack),
            ..row(
                "h_interpreter_opens_untrusted_code",
                NotGoverned,
                NONE,
                Access::InterpOpenCode { object_trusted: false },
                ALLOW,
            )
        },
        row(
            "h_maps_trusted",
            NotGoverned,
            NONE,
            Access::MapExec { object_trusted: true },
            ALLOW,
        ),
        // Precedence: A1 > A6 > A5 > A2 > A3 > V1.
        row(
            "precedence_a1_over_a6_and_a3",
            Governed,
            obj(SetMask::CREDENTIAL_STORES | SetMask::TRUST_ANCHORS | SetMask::PERSISTENCE),
            W,
            refuse(A1),
        ),
        row(
            "precedence_a6_over_a5",
            Governed,
            obj(SetMask::TRUST_ANCHORS | SetMask::KERNEL_CODE),
            W,
            refuse(A6),
        ),
        row(
            "precedence_a5_over_a2",
            Governed,
            obj(SetMask::KERNEL_CODE | SetMask::BACKUPS),
            W,
            refuse(A5),
        ),
        row(
            "precedence_a2_over_a3",
            Governed,
            obj(SetMask::BACKUPS | SetMask::PERSISTENCE),
            W,
            refuse(A2),
        ),
        row(
            "precedence_a3_over_v1",
            Governed,
            obj(SetMask::PERSISTENCE | SetMask::USER_FILES),
            W,
            refuse(A3),
        ),
    ];
    // M4: membership missing from the object maps but found by the path
    // matcher is added, never removed.
    let sets = ObjectSets::compiled(&Homes {
        homes: vec!["/home/alice".to_owned()],
    });
    let by_object = SetMask::EMPTY;
    let path_added = ObjectView {
        sets: by_object.union(sets.sets_of(Path::new("/home/alice/.config/autostart/x.desktop"))),
        ..NONE
    };
    v.push(row(
        "m4_path_matcher_adds_membership",
        Governed,
        path_added,
        W,
        refuse(A3),
    ));
    let object_kept = ObjectView {
        sets: SetMask(SetMask::CREDENTIAL_STORES).union(sets.sets_of(Path::new("/tmp/moved-key"))),
        ..NONE
    };
    v.push(row(
        "m4_moved_member_stays_member",
        Governed,
        object_kept,
        R,
        refuse(A1),
    ));
    v
}

fn view(subject: Subject, class: TrustClass) -> TreeView {
    let base = ProcFlags::at_exec(class);
    // A governed subject with a trusted executable is one that was tainted
    // or hijacked: the class alone never exempts it.
    let governed = ProcFlags(base.0 | if class.is_trusted() { ProcFlags::HIJACKED } else { 0 });
    let root = ProcFlags(governed.0 | ProcFlags::ROOTCRED);
    let tree = |bits| Some(TreeFlags(bits));
    let mut v = match subject {
        Subject::NotGoverned => TreeView::from_flags(base, None),
        Subject::Governed => TreeView::from_flags(governed, tree(0)),
        Subject::GovernedRoot => TreeView::from_flags(root, tree(0)),
        Subject::DocRead | Subject::DocReadAllowed => TreeView::from_flags(governed, tree(TreeFlags::DOC_READ)),
        Subject::TreeMissing => TreeView::from_flags(governed, None),
        Subject::NetConnected | Subject::NetConnectedAllowed => {
            TreeView::from_flags(governed, tree(TreeFlags::NET_CONNECTED))
        }
    };
    if matches!(subject, Subject::DocReadAllowed | Subject::NetConnectedAllowed) {
        v.doc_send_allowed = true;
    }
    v
}

#[test]
fn decide_truth_table() {
    let rows = rows();
    assert!(rows.len() > 90);
    let mut cases = 0;
    for class in TrustClass::ALL {
        for r in &rows {
            let tree = view(r.subject, class);
            let (expect, effect) = if r.subject == Subject::NotGoverned && tree.governed {
                // Only an untrusted executable: never treated as N1.
                assert_eq!(class, TrustClass::Untrusted, "{}", r.name);
                (r.governed_expect, None)
            } else {
                (r.expect, r.effect)
            };
            assert_eq!(decide(&tree, &r.object, r.access), expect, "{} for {class:?}", r.name);
            assert_eq!(
                side_effect(&tree, r.access),
                effect,
                "{} side effect for {class:?}",
                r.name
            );
            cases += 1;
        }
    }
    assert_eq!(cases, rows.len() * TrustClass::ALL.len());
}

#[test]
fn governed_flags_follow_design() {
    for bit in [
        ProcFlags::UNTRUSTED,
        ProcFlags::HIJACKED,
        ProcFlags::INTERP,
        ProcFlags::NETPIPE,
        ProcFlags::PENDING_HASH,
        ProcFlags::INTERP_PENDING,
    ] {
        assert!(ProcFlags(bit).governed());
    }
    for bit in [
        ProcFlags::NETIO,
        ProcFlags::ROOTCRED,
        ProcFlags::NETDATA,
        ProcFlags::EXEC_UNTRUSTED,
        ProcFlags::SD_STOPPED,
        ProcFlags::PKGFILE,
        ProcFlags::OPERAND_BOUND,
        ProcFlags::NETREAD,
    ] {
        assert!(!ProcFlags(bit).governed());
    }
    assert!(ProcFlags::at_exec(TrustClass::Untrusted).governed());
    for class in TrustClass::ALL.into_iter().filter(|c| c.is_trusted()) {
        assert!(!ProcFlags::at_exec(class).governed());
    }
}

/// Audit M9: a view whose `governed` and `root_cred` fields were left false
/// but whose flags carry a governing bit or `PT_ROOTCRED` is decided as
/// governed (root).
#[test]
fn loose_booleans_do_not_fail_open() {
    let mut hand = TreeView {
        governed: false,
        flags: ProcFlags(ProcFlags::UNTRUSTED),
        tree: Some(TreeFlags(0)),
        root_cred: false,
        doc_send_allowed: false,
    };
    assert_eq!(decide(&hand, &CRED, R), refuse(RefuseRule::A1));
    assert_eq!(decide(&hand, &NONE, Access::KernelLoad), refuse(RefuseRule::A5));
    assert_eq!(
        side_effect(&hand, Access::MapExec { object_trusted: false }),
        None,
        "an already governed process is not hijacked again"
    );
    assert_eq!(decide(&hand, &INITCTL, W), ALLOW);
    hand.flags = ProcFlags(ProcFlags::UNTRUSTED | ProcFlags::ROOTCRED);
    assert_eq!(decide(&hand, &INITCTL, W), refuse(RefuseRule::A6));
    assert_eq!(
        decide(
            &hand,
            &NONE,
            Access::UnixConnect {
                listener: ListenerClass::RootDaemon
            }
        ),
        refuse(RefuseRule::A6)
    );
}

/// Audit S10: `SOCK_NONBLOCK` and `SOCK_CLOEXEC` do not hide a raw socket.
#[test]
fn raw_socket_flags_are_masked() {
    let tree = TreeView::from_flags(ProcFlags(ProcFlags::UNTRUSTED), Some(TreeFlags(0)));
    for kind in [3u16, 3 | 0o4000, 3 | 0x800] {
        assert_eq!(
            decide(
                &tree,
                &NONE,
                Access::SockCreate {
                    family: 2,
                    kind,
                    protocol: 0
                }
            ),
            refuse(RefuseRule::Egress),
            "kind {kind:#x}"
        );
    }
    assert_eq!(
        decide(
            &tree,
            &NONE,
            Access::SockCreate {
                family: 2,
                kind: 1 | 0x800,
                protocol: 0
            }
        ),
        ALLOW
    );
}

/// Design 4.2 and 4.4 (M16): the family table. ICMP datagram sockets count
/// as ICMP sockets and are refused like raw ones; MPTCP is TCP.
#[test]
fn n_socket_family_table() {
    let tree = TreeView::from_flags(ProcFlags(ProcFlags::UNTRUSTED), Some(TreeFlags(0)));
    let cases: [(u16, u16, u16, bool); 18] = [
        (2, 1, 0, true),    // AF_INET stream
        (2, 1, 6, true),    // TCP
        (2, 1, 262, true),  // MPTCP
        (10, 2, 0, true),   // AF_INET6 datagram
        (10, 2, 17, true),  // UDP
        (2, 2, 1, false),   // ICMP datagram socket
        (10, 2, 58, false), // ICMPv6 datagram socket
        (2, 3, 6, false),   // raw
        (2, 1, 132, false), // SCTP stream
        (2, 5, 132, false), // SCTP seqpacket
        (1, 1, 0, true),    // AF_UNIX
        (16, 3, 0, true),   // AF_NETLINK (raw type is how netlink sockets are made)
        (38, 5, 0, true),   // AF_ALG
        (17, 3, 0, false),  // AF_PACKET
        (31, 1, 3, false),  // AF_BLUETOOTH RFCOMM
        (40, 1, 0, false),  // AF_VSOCK
        (44, 3, 0, false),  // AF_XDP
        (30, 5, 0, false),  // AF_TIPC
    ];
    for (family, kind, protocol, ok) in cases {
        assert_eq!(
            super::socket_allowed(family, kind, protocol),
            ok,
            "{family}/{kind}/{protocol}"
        );
        let want = if ok { ALLOW } else { refuse(RefuseRule::Egress) };
        assert_eq!(
            decide(
                &tree,
                &NONE,
                Access::SockCreate {
                    family,
                    kind: kind | 0o4000,
                    protocol
                }
            ),
            want,
            "{family}/{kind}/{protocol}"
        );
    }
}
/// Every set object of the compiled floor, for the path-level tests below.
fn floor() -> ObjectSets {
    ObjectSets::compiled(&Homes {
        homes: vec!["/root".to_owned(), "/home/alice".to_owned()],
    })
}

fn governed_root() -> TreeView {
    TreeView::from_flags(
        ProcFlags(ProcFlags::UNTRUSTED | ProcFlags::ROOTCRED),
        Some(TreeFlags(0)),
    )
}

fn at(sets: &ObjectSets, path: &str) -> ObjectView {
    ObjectView {
        sets: sets.sets_of(Path::new(path)),
        ..NONE
    }
}

/// F-B0L3-2: a governed rename or rmdir of any directory that holds a
/// `trust-anchors` member, at any level below `/`, is refused; other
/// directories keep the ordinary rules.
#[test]
fn trust_anchor_parent_rename_refused() {
    let sets = floor();
    let t = governed_root();
    for dir in [
        "/var/lib/dpkg",
        "/var/lib/dpkg/info",
        "/var/lib",
        "/var",
        "/etc/apt",
        "/etc/apt/sources.list.d",
        "/etc",
        "/usr/share/keyrings",
        "/var/cache/dnf",
        "/var/lib/apt/lists",
        "/boot",
        "/boot/grub",
    ] {
        let o = at(&sets, dir);
        assert_eq!(
            decide(&t, &o, RENAME_SRC),
            Decision::Refuse(RefuseRule::A6),
            "rename of {dir}"
        );
        assert_eq!(
            decide(&t, &o, Access::Rmdir),
            Decision::Refuse(RefuseRule::A6),
            "rmdir of {dir}"
        );
    }
    assert!(!sets.sets_of(Path::new("/")).has(SetMask::ANCHOR_ANCESTOR));
    for dir in ["/home/alice/projects", "/srv/data", "/opt/tool"] {
        let o = at(&sets, dir);
        assert_eq!(decide(&t, &o, RENAME_SRC), Decision::Allow, "rename of {dir}");
    }
}

/// X-12: only the manager that opened an untrusted package file writes its
/// own database; repository metadata, sources and keyrings stay refused, and
/// governed root without `PT_PKGFILE` is refused the database too
/// (`package_db_rewrite_by_governed_root_refused`).
#[test]
fn pkgfile_manager_writes_only_its_database() {
    let sets = floor();
    let pkgmgr = TreeView::from_flags(
        ProcFlags(ProcFlags::INTERP | ProcFlags::PKGFILE | ProcFlags::ROOTCRED),
        Some(TreeFlags(0)),
    );
    let status = at(&sets, "/var/lib/dpkg/status");
    assert!(status.sets.has(SetMask::PKGDB));
    assert_eq!(decide(&pkgmgr, &status, W), Decision::Allow);
    for refused in [
        "/var/lib/apt/lists/deb.debian.org_dists_stable_InRelease",
        "/etc/apt/sources.list",
        "/usr/share/keyrings/debian-archive-keyring.gpg",
        "/boot/vmlinuz",
    ] {
        assert_eq!(
            decide(&pkgmgr, &at(&sets, refused), W),
            Decision::Refuse(RefuseRule::A6),
            "{refused}"
        );
    }
    assert_eq!(
        decide(&governed_root(), &status, W),
        Decision::Refuse(RefuseRule::A6),
        "package_db_rewrite_by_governed_root_refused"
    );
}
