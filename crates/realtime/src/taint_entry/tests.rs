#![allow(clippy::indexing_slicing, clippy::cast_possible_truncation)]

use super::*;
use crate::taint::{ID_PKGMGR, PT_HIJACKED, PT_OPERAND_BOUND, PT_UNTRUSTED};

#[test]
fn struct_sizes_match_entry_h() {
    assert_eq!(OptKey::default().to_kernel_bytes().len(), 16);
    assert_eq!(ImplicitRow::default().to_kernel_bytes().len(), 40);
    assert_eq!(EntryProc::KERNEL_SIZE, 120);
    assert_eq!(EntryProc::FB_KERNEL_SIZE, EntryProc::KERNEL_SIZE + 8);
}

#[test]
fn opt_key_layout() {
    let b = OptKey {
        id: 7,
        hash: 0x1122_3344_5566_7788,
    }
    .to_kernel_bytes();
    assert_eq!(b.get(0..4), Some(&7u32.to_ne_bytes()[..]));
    assert_eq!(b.get(4..8), Some(&[0u8; 4][..]), "explicit padding is zero");
    assert_eq!(b.get(8..16), Some(&0x1122_3344_5566_7788u64.to_ne_bytes()[..]));
}

#[test]
fn entry_proc_decodes_kernel_layout() {
    let mut b = vec![0u8; EntryProc::FB_KERNEL_SIZE];
    b[0..4].copy_from_slice(&id_word(ID_INTERP as u16, 3, 2).to_ne_bytes());
    b[4..8].copy_from_slice(&(EP_BIND | EP_CWD).to_ne_bytes());
    b[8..16].copy_from_slice(&9u64.to_ne_bytes());
    let key = ObjKey {
        fs: 1,
        subvol: 2,
        ino: 3,
        generation: 4,
    };
    b[16..40].copy_from_slice(&key.to_kernel_bytes());
    b[40..48].copy_from_slice(&5u64.to_ne_bytes());
    b[48..56].copy_from_slice(&6u64.to_ne_bytes());
    b[64..72].copy_from_slice(&7u64.to_ne_bytes());
    b[104..108].copy_from_slice(&3u32.to_ne_bytes());
    let e = EntryProc::from_kernel_bytes(&b).unwrap();
    assert_eq!(word_grammar(e.id_bits), 3);
    assert_eq!(word_tool(e.id_bits), 2);
    assert_eq!(e.id_bits & ID_BITS_MASK, ID_INTERP);
    assert_eq!(e.eflags, EP_BIND | EP_CWD);
    assert_eq!(e.lit_hash, 9);
    assert_eq!(e.cwd, key);
    assert_eq!((e.code_obj, e.sub_hash), (5, 6));
    assert_eq!(e.impl_names, [7, 0, 0, 0]);
    assert_eq!(e.chain_len, 3);
    assert_eq!(EntryProc::from_kernel_bytes(&b[..100]), None);
}

#[test]
fn id_word_layout() {
    assert_eq!(id_word(0x00c5, 0x12, 0x34), 0x3412_00c5);
    assert_eq!(word_grammar(0x3412_00c5), 0x12);
    assert_eq!(word_tool(0x3412_00c5), 0x34);
}

#[test]
fn tables_encode_with_present_bits() {
    let t = EntryTables {
        opts: vec![(1, 10, 2)],
        grammars: vec![(1, 0x20)],
        names: vec![(11, 1)],
        implicit: vec![ImplicitSpec {
            tool: 2,
            flags: IMPL_NEEDS_SUB,
            names: vec![5, 6],
        }],
        subs: vec![(2, 12)],
    };
    let e = t.encode().unwrap();
    assert_eq!(e.opts.len(), 1);
    assert_eq!(e.grammars, vec![(1, (0x20 | GF_PRESENT).to_ne_bytes())]);
    assert_eq!(e.names, vec![(11u64.to_ne_bytes(), 1u32.to_ne_bytes())]);
    let (idx, row) = e.implicit.first().unwrap();
    assert_eq!(*idx, 2);
    assert_eq!(row.get(0..4), Some(&(IMPL_NEEDS_SUB | IMPL_PRESENT).to_ne_bytes()[..]));
    assert_eq!(row.get(4..8), Some(&2u32.to_ne_bytes()[..]));
    assert_eq!(row.get(16..24), Some(&6u64.to_ne_bytes()[..]));
    assert_eq!(e.subs.len(), 1);

    let bad = EntryTables {
        opts: vec![(0, 1, 1)],
        ..EntryTables::default()
    };
    assert_eq!(bad.encode(), Err(TableError::ZeroId));
    let many = EntryTables {
        implicit: vec![ImplicitSpec {
            tool: 1,
            flags: 0,
            names: vec![1, 2, 3, 4, 5],
        }],
        ..EntryTables::default()
    };
    assert_eq!(many.encode(), Err(TableError::TooManyNames(1)));
}

fn proc(flags: u32, id: u32) -> ProcFacts {
    ProcFacts {
        flags,
        id_word: id,
        family: false,
        sd: false,
    }
}

#[test]
fn writer_bits_table() {
    // (flags, identity, family, sd, expected bits)
    let cases: &[(u32, u32, bool, bool, u32)] = &[
        (0, 0, false, false, 0),
        (PT_NETDATA, 0, false, false, W_NETDATA),
        (PT_UNTRUSTED, 0, false, false, W_GOV),
        (PT_NETIO, ID_NETFETCH, false, false, W_MARKING),
        (PT_NETIO | PT_NETDATA, ID_SHELL, false, false, W_NETDATA | W_MARKING),
        // PT_NETIO alone does not make a non-fetcher marking.
        (PT_NETIO, 0, false, false, 0),
        (PT_NETREAD, 0, false, false, W_MARKING),
        // N3: the non-governed family and sd pass nothing on.
        (PT_NETDATA | PT_NETIO, ID_PKGMGR | ID_NETFETCH, true, false, 0),
        (PT_NETDATA, 0, false, true, 0),
        // A governed family member is no longer exempt.
        (PT_NETDATA | PT_INTERP, ID_PKGMGR, true, false, W_NETDATA | W_GOV),
    ];
    for &(flags, id, family, sd, want) in cases {
        let p = ProcFacts {
            flags,
            id_word: id,
            family,
            sd,
        };
        assert_eq!(p.writer_bits(), want, "{p:?}");
    }
}

#[test]
fn reader_flags_table() {
    let p = proc(0, ID_SHELL);
    // S3-4: an inherited PT_NETDATA or a governed writer does not make the reader marking.
    assert_eq!(p.reader_flags(W_NETDATA, false), PT_NETDATA);
    assert_eq!(p.reader_flags(W_GOV, false), PT_NETDATA);
    // MF-7: what a marking writer (cat of a download) passes on is network data.
    assert_eq!(p.reader_flags(W_MARKING, false), PT_NETREAD | PT_NETDATA);
    assert_eq!(p.reader_flags(W_NETDATA, true), PT_NETDATA | PT_NETPIPE);
    assert_eq!(
        p.reader_flags(W_MARKING, true),
        PT_NETREAD | PT_NETDATA | PT_NETPIPE,
        "cat x | sh"
    );
    assert_eq!(p.reader_flags(0, true), 0);
    let fam = ProcFacts {
        family: true,
        ..proc(0, ID_PKGMGR)
    };
    assert_eq!(fam.reader_flags(W_NETDATA | W_MARKING, true), 0);
}

#[test]
fn net_io_table() {
    assert_eq!(proc(0, 0).net_io_flags(false), PT_NETIO | PT_NETDATA);
    // TR-5b: a shell at its own inet I/O, an inline interpreter.
    assert_eq!(
        proc(0, ID_SHELL).net_io_flags(false),
        PT_NETIO | PT_NETDATA | PT_NETPIPE
    );
    assert_eq!(
        proc(0, ID_INTERP).net_io_flags(true),
        PT_NETIO | PT_NETDATA | PT_NETPIPE
    );
    assert_eq!(proc(0, ID_INTERP).net_io_flags(false), PT_NETIO | PT_NETDATA);
    let sd = ProcFacts {
        sd: true,
        ..proc(0, ID_SHELL)
    };
    assert_eq!(sd.net_io_flags(true), PT_NETIO);
}

#[test]
fn net_derived_read_table() {
    assert_eq!(proc(0, 0).net_derived_read_flags(), PT_NETREAD);
    assert_eq!(proc(0, ID_INTERP).net_derived_read_flags(), PT_NETREAD | PT_NETPIPE);
    assert_eq!(proc(0, ID_SHELL).net_derived_read_flags(), PT_NETREAD | PT_NETPIPE);
    let fam = ProcFacts {
        family: true,
        ..proc(0, ID_SHELL)
    };
    assert_eq!(fam.net_derived_read_flags(), 0);
}

#[test]
fn marking_table() {
    assert!(proc(PT_NETREAD, 0).marking());
    assert!(proc(PT_NETIO, ID_INTERP).marking());
    assert!(
        !proc(PT_NETDATA, ID_INTERP).marking(),
        "inherited network data does not mark"
    );
    assert!(!proc(PT_NETIO, ID_PKGMGR).marking());
}

#[test]
fn h6_table() {
    let py = id_word(u16::try_from(ID_INTERP).unwrap(), 2, 0);
    assert!(h6_applies(0, py));
    assert!(h6_applies(PT_INTERP_PENDING, py), "pending counts as not governed");
    assert!(h6_applies(PT_OPERAND_BOUND | PT_NETIO, py));
    assert!(!h6_applies(PT_INTERP, py));
    assert!(!h6_applies(PT_HIJACKED, py));
    assert!(!h6_applies(0, ID_SHELL));
    assert!(
        !h6_applies(0, ID_INTERP),
        "INTERP by linkage only (vim with libpython): D-3"
    );
}

#[test]
fn code_extension_table() {
    for name in [
        "a.py",
        "x.pyc",
        "evil.pth",
        "m.mjs",
        "lib.pm",
        "A.class",
        "app.jar",
        "s.sh",
        "z.pyz",
        "evil.ts",
        "Evil.java",
        "x.awk",
        "a.ps1",
        "m.psm1",
        "a.phar",
        "s.R",
        "x.jl",
        "init.el",
        "b.groovy",
        "b.kts",
        "a.coffee",
        "x.pyw",
    ] {
        assert!(code_extension(name.as_bytes()), "{name}");
    }
    for name in ["a.txt", "py", ".py", "a.py.txt", "a.json", "a.", "x.r", "Makefile"] {
        assert!(!code_extension(name.as_bytes()), "{name}");
    }
}

#[test]
fn pkg_decision_table() {
    use PkgDecision::{AfterHold, Allow, Govern};
    let cases: &[(bool, u32, u32, bool, PkgDecision)] = &[
        // (i): an untrusted, unverified regular file outside the managers' paths.
        (false, 0, 0, false, Govern),
        (false, OM_NET_DERIVED, 0, true, Govern),
        (true, 0, 0, false, Allow),
        (false, OM_PKGFILE_OK, 0, false, Allow),
        (false, 0, PKGDIR_LISTED | PKGDIR_EXEMPT, false, Allow),
        // Cache paths and family creations wait for the verification hold.
        (false, 0, PKGDIR_LISTED | PKGDIR_CACHE, true, AfterHold),
        (false, OM_PKGMGR_WRITTEN, 0, true, AfterHold),
        // MF-2: dpkg reading the info/ files it wrote is not a package read, hold or not.
        (
            false,
            OM_PKGMGR_WRITTEN,
            PKGDIR_LISTED | PKGDIR_EXEMPT | PKGDIR_MARK,
            true,
            Allow,
        ),
        // Without the hold they are never governed by a race (degraded, reported).
        (false, 0, PKGDIR_LISTED | PKGDIR_CACHE, false, Allow),
        (false, OM_PKGMGR_WRITTEN, 0, false, Allow),
    ];
    for &(trusted, mark, dir, hold, want) in cases {
        assert_eq!(
            pkg_decision(trusted, mark, dir, hold),
            want,
            "{trusted} {mark:#x} {dir:#x} {hold}"
        );
    }
}

#[test]
fn user_writable_directories_lose_the_exemption() {
    // MF-3: /run/user/<uid>/x.deb, /run/lock/x.deb below the exempt /run.
    let run = PKGDIR_LISTED | PKGDIR_EXEMPT;
    assert_eq!(pkg_dir_effective(run, true), PKGDIR_LISTED);
    assert_eq!(
        pkg_decision(false, 0, pkg_dir_effective(run, true), false),
        PkgDecision::Govern
    );
    assert_eq!(pkg_dir_effective(run, false), run, "root's own directories keep it");
    let cache = PKGDIR_LISTED | PKGDIR_CACHE | PKGDIR_MARK;
    assert_eq!(pkg_dir_effective(cache, true), cache);
}

#[test]
fn bind_keeps_a_process_with_more_code_governed() {
    // MF-6c: awk -f trusted.awk -f evil.awk.
    assert_eq!(bind_flags(true, false), (PT_OPERAND_BOUND, PT_INTERP_PENDING));
    assert_eq!(bind_flags(true, true), (PT_OPERAND_BOUND, 0), "bound, still pending");
    assert_eq!(bind_flags(false, true), (PT_INTERP, PT_INTERP_PENDING));
    // A fork copies EP_FORK_COPY only; the child's own exec decides again.
    assert_eq!(
        EP_NORELEASE & (EP_FAMILY | EP_PKGMGR | EP_INLINE | EP_CODE_STREAM | EP_SHEBANG),
        0
    );
}

#[test]
fn pkg_dirs_are_absolute_and_unique() {
    let mut seen = std::collections::HashSet::new();
    for (path, bits) in PKG_DIRS {
        assert!(path.starts_with('/') && !path.ends_with('/'), "{path}");
        assert!(seen.insert(*path), "{path} listed twice");
        assert_ne!(bits & (PKGDIR_EXEMPT | PKGDIR_CACHE | PKGDIR_MARK), 0, "{path}");
        assert!(
            bits & PKGDIR_EXEMPT == 0 || bits & PKGDIR_CACHE == 0,
            "{path}: exempt and cache exclude each other"
        );
    }
    let bits = |p: &str| PKG_DIRS.iter().find(|(d, _)| *d == p).map(|(_, b)| *b);
    assert_eq!(bits("/var/cache/apt/archives"), Some(PKGDIR_CACHE | PKGDIR_MARK));
    assert_eq!(bits("/var/cache/apt"), Some(PKGDIR_EXEMPT));
}

#[test]
fn bind_flags_table() {
    assert_eq!(bind_flags(true, false), (PT_OPERAND_BOUND, PT_INTERP_PENDING));
    assert_eq!(bind_flags(false, false), (PT_INTERP, PT_INTERP_PENDING));
}
