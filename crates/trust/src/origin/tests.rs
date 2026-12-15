use super::*;
use crate::store::StoreLimits;
use std::path::Path;

fn key(ino: u64) -> ObjKey {
    ObjKey {
        fs: 1,
        subvol: 0,
        ino,
        generation: 7,
    }
}

fn ident(ino: u64) -> IdentityKey {
    IdentityKey {
        obj: key(ino),
        ctime_ns: 1_000,
        size: 4096,
    }
}

fn actor(exe: u64, bits: u16) -> Actor {
    Actor {
        exe: Some(ident(exe)),
        id_word: u32::from(bits) | (3 << 16),
        governed: false,
        netpipe: false,
        tree_id: 0,
        tgid: 100,
        start_boottime: 5,
    }
}

fn governed(exe: u64) -> Actor {
    Actor {
        governed: true,
        tree_id: 99,
        ..actor(exe, 0)
    }
}

fn host(s: &str) -> Option<String> {
    host_of_url(s.as_bytes()).map(|h| h.as_str().to_owned())
}

fn store() -> (tempfile::TempDir, TrustStore) {
    store_with(StoreLimits::default())
}

fn store_with(limits: StoreLimits) -> (tempfile::TempDir, TrustStore) {
    let dir = tempfile::tempdir().unwrap();
    let s = TrustStore::open_with_limits(&dir.path().join("trust"), limits).unwrap();
    (dir, s)
}

const SHA: Sha256 = Sha256([7; 32]);

#[test]
fn compiled_origin_sets_parse_and_set_role_bits() {
    let sets = OriginSets::compiled();
    for role in OriginRole::ALL {
        assert!(!sets.names(role).is_empty(), "{role:?}");
        assert!(sets.names(role).iter().all(|n| valid_name(n)), "{role:?}");
    }
    let objsets = crate::ObjectSets::compiled(&crate::pattern::Homes::from_passwd("root:x:0:0::/root:/bin/sh\n"));
    let role = |p: &str| OriginRole::of_word(u32::from(objsets.identity_bits(Path::new(p), &[])));
    assert_eq!(role("/usr/lib/firefox/firefox"), Some(OriginRole::Browser));
    assert_eq!(role("/opt/google/chrome/chrome"), Some(OriginRole::Browser));
    assert_eq!(role("/usr/lib/thunderbird/thunderbird"), Some(OriginRole::MailClient));
    assert_eq!(role("/usr/bin/tar"), Some(OriginRole::ArchiveTool));
    assert_eq!(role("/usr/bin/x86_64-linux-gnu-ld.bfd"), Some(OriginRole::Toolchain));
    assert_eq!(role("/usr/bin/rustc"), Some(OriginRole::Toolchain));
    assert_eq!(role("/usr/bin/cat"), None);
    // The other identity bits are kept.
    let bash = objsets.identity_bits(Path::new("/bin/bash"), &[]);
    assert_ne!(bash & bits::SHELL, 0);
    assert_eq!(bash & bits::ORIGIN_ROLES, 0);
    // The grammar and tool ids above bit 15 never read as roles.
    assert_eq!(OriginRole::of_word(0xffff_0000), None);
    // Precedence when a name is in two lists.
    assert_eq!(
        OriginRole::of_word(u32::from(bits::TOOLCHAIN | bits::BROWSER)),
        Some(OriginRole::Browser)
    );
}

#[test]
fn origin_sets_file_bounded() {
    let file = |body: &str| format!("schema = \"prx-sd-b0-tuning/1\"\n[origin_sets]\n{body}");
    // A list left out keeps the compiled one; a list given replaces it.
    let sets = OriginSets::parse(&file("browsers = [\"mybrowser\", \"other-*\"]")).unwrap();
    assert_eq!(sets.names(OriginRole::Browser), ["mybrowser", "other-*"]);
    assert_eq!(
        sets.names(OriginRole::Toolchain),
        OriginSets::compiled().names(OriginRole::Toolchain)
    );
    assert_ne!(sets.role_bits("other-x") & bits::BROWSER, 0);
    assert_eq!(sets.role_bits("firefox") & bits::BROWSER, 0);
    for bad in ["a/b", "", "*", "x y", "../x", "*.*", &"n".repeat(65)] {
        assert!(
            matches!(
                OriginSets::parse(&file(&format!("toolchains = [{bad:?}]"))),
                Err(OriginSetsError::BadName { role: "toolchains", .. })
            ),
            "{bad:?}"
        );
    }
    let many = (0..=MAX_NAMES_PER_ROLE)
        .map(|i| format!("\"n{i}\""))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        OriginSets::parse(&file(&format!("mail_clients = [{many}]"))),
        Err(OriginSetsError::TooMany("mail_clients"))
    );
    assert!(matches!(
        OriginSets::parse(&file("shells = [\"sh\"]")),
        Err(OriginSetsError::Parse(_))
    ));
    assert!(matches!(
        OriginSets::parse("schema = \"other\"\n[origin_sets]\n"),
        Err(OriginSetsError::Parse(_))
    ));
    // Relaxing data lapses to the compiled lists.
    assert_eq!(effective_origin_sets(Some(sets.clone()), true), sets);
    assert_eq!(effective_origin_sets(Some(sets), false), OriginSets::compiled());
    assert_eq!(effective_origin_sets(None, true), OriginSets::compiled());
}

#[test]
fn host_of_origin_url() {
    assert_eq!(host("https://Example.COM/a/b?c#d").as_deref(), Some("example.com"));
    assert_eq!(
        host("http://user:pw@dl.example.org:8443/x").as_deref(),
        Some("dl.example.org")
    );
    assert_eq!(host("https://example.com.").as_deref(), Some("example.com"));
    assert_eq!(host("https://example.com:").as_deref(), Some("example.com"));
    assert_eq!(host("ftp://files.example.net").as_deref(), Some("files.example.net"));
    assert_eq!(
        host("blob:https://app.example.com/8f0e-11").as_deref(),
        Some("app.example.com")
    );
    assert_eq!(host("https://[2001:DB8::1]:443/x").as_deref(), Some("[2001:db8::1]"));
    assert_eq!(host("https://192.0.2.7/f").as_deref(), Some("192.0.2.7"));
    assert_eq!(host("https://example.com/f\0").as_deref(), Some("example.com"));
    // No host, or not one we would show.
    for none in [
        "",
        "example.com",
        "file:///home/u/x",
        "data:text/plain,hi",
        "javascript://example.com/",
        "https://",
        "https://exa mple.com/",
        "https://ex%61mple.com/",
        "https://bücher.example/",
        "https://a..b/",
        "https://example.com:99999/",
        "https://example.com:8x/",
        "https://[zz::1]/",
        "https://[::1/",
        "https://\u{202e}moc.elpmaxe/",
    ] {
        assert_eq!(host(none), None, "{none:?}");
    }
    let long_label = format!("https://{}.example/", "a".repeat(64));
    assert_eq!(host(&long_label), None);
    let long_host = format!("https://{}x/", "abcdefghi.".repeat(26));
    assert_eq!(host(&long_host), None);
    assert_eq!(host_of_url(&[0xff, 0xfe]), None);
}

#[test]
fn host_captured_only_from_the_creating_program() {
    let browser = actor(10, bits::BROWSER);
    let mut rec = CreationRecord::created(&browser, 1);
    assert_eq!(rec.role, Some(OriginRole::Browser));
    // The browser (or a helper process of the same executable) sets it.
    let helper = Actor {
        tgid: 101,
        start_boottime: 9,
        ..browser
    };
    assert_eq!(
        rec.on_origin_xattr(&helper, Some(b"https://dl.example.com/tool"), 2),
        XattrOutcome::Captured
    );
    assert_eq!(rec.host().map(BoundedStr::as_str), Some("dl.example.com"));
    // The browser may replace or clear its own value.
    assert_eq!(
        rec.on_origin_xattr(&browser, Some(b"data:,x"), 3),
        XattrOutcome::Cleared
    );
    assert_eq!(rec.host, HostState::Absent);
    assert_eq!(
        rec.on_origin_xattr(&browser, Some(b"https://b.example/"), 4),
        XattrOutcome::Captured
    );
    assert_eq!(rec.on_origin_xattr(&browser, None, 5), XattrOutcome::Cleared);
    assert_eq!(rec.touched_ms, 5);
}

#[test]
fn host_invalidated_by_any_other_program() {
    let browser = actor(10, bits::BROWSER);
    let others = [
        // Another program (a shell running setfattr).
        actor(11, 0),
        // The same executable, but governed (a hijacked browser).
        Actor {
            governed: true,
            ..browser
        },
        // A process whose executable is unknown.
        Actor { exe: None, ..browser },
        // Another browser.
        actor(12, bits::BROWSER),
    ];
    for other in others {
        let mut rec = CreationRecord::created(&browser, 1);
        rec.on_origin_xattr(&browser, Some(b"https://good.example/"), 2);
        assert_eq!(
            rec.on_origin_xattr(&other, Some(b"https://evil.example/"), 3),
            XattrOutcome::Invalidated,
            "{other:?}"
        );
        assert_eq!(rec.host, HostState::Invalidated);
        // Removal by another program invalidates too, and nothing restores it,
        // not even the browser.
        assert_eq!(
            rec.on_origin_xattr(&browser, Some(b"https://good.example/"), 4),
            XattrOutcome::Unchanged
        );
        assert_eq!(rec.host(), None);
        let mut rec = CreationRecord::created(&browser, 1);
        assert_eq!(rec.on_origin_xattr(&other, None, 2), XattrOutcome::Invalidated);
    }
    // A program that is not a browser never captures a host for its own file.
    let tar = actor(20, bits::ARCHIVE_TOOL);
    let mut rec = CreationRecord::created(&tar, 1);
    assert_eq!(
        rec.on_origin_xattr(&tar, Some(b"https://x.example/"), 2),
        XattrOutcome::Invalidated
    );
    // A governed creator never captures one either.
    let mut rec = CreationRecord::created(&governed(30), 1);
    assert_eq!(rec.role, None);
    assert_eq!(
        rec.on_origin_xattr(&governed(30), Some(b"https://x.example/"), 2),
        XattrOutcome::Invalidated
    );
}

#[test]
fn origin_rules_in_order() {
    let fixed = Media::Fixed;
    let usb = Media::of_mount("/run/media/u/STICK", false, Some([0xab; 16]));
    let derive = |rec: Option<&CreationRecord>, net: bool, media: &Media| {
        derive_origin(&ExecFacts {
            record: rec,
            creator_sha: Some(SHA),
            net_derived: net,
            media,
        })
    };
    let rec = |a: &Actor| CreationRecord::created(a, 1);

    // Browser and mail client: Download, with the captured host only.
    let mut b = rec(&actor(10, bits::BROWSER));
    b.on_origin_xattr(&actor(10, bits::BROWSER), Some(b"https://dl.example.com/x"), 2);
    assert_eq!(
        derive(Some(&b), false, &usb),
        Origin::Download {
            creator_exe: SHA,
            host: BoundedStr::new("dl.example.com")
        }
    );
    b.on_origin_xattr(&actor(11, 0), Some(b"https://spoof.example/"), 3);
    assert_eq!(
        derive(Some(&b), false, &fixed),
        Origin::Download {
            creator_exe: SHA,
            host: None
        }
    );
    let m = rec(&actor(10, bits::MAIL_CLIENT));
    assert!(matches!(
        derive(Some(&m), false, &fixed),
        Origin::Download { host: None, .. }
    ));

    // Network data: the object's mark, or a creator running network code.
    let cat = rec(&actor(40, 0));
    assert_eq!(
        derive(Some(&cat), true, &fixed),
        Origin::NetworkPipe { writer_exe: SHA }
    );
    assert_eq!(
        derive(None, true, &usb),
        Origin::NetworkPipe {
            writer_exe: UNKNOWN_EXE
        }
    );
    let netpipe = Actor {
        netpipe: true,
        governed: true,
        ..actor(41, 0)
    };
    assert_eq!(
        derive(Some(&rec(&netpipe)), false, &fixed),
        Origin::NetworkPipe { writer_exe: SHA }
    );
    // A browser running network code is not a download.
    let hijacked_browser = Actor {
        netpipe: true,
        ..actor(10, bits::BROWSER)
    };
    assert!(matches!(
        derive(Some(&rec(&hijacked_browser)), false, &fixed),
        Origin::NetworkPipe { .. }
    ));

    // Governed creator: Extracted, with the creator as parent; before the
    // toolchain and archive roles and before removable media.
    let g = rec(&governed(30));
    assert_eq!(
        derive(Some(&g), false, &usb),
        Origin::Extracted {
            parent: Some(ident(30))
        }
    );
    // A governed browser is not a download.
    let gb = rec(&Actor {
        governed: true,
        ..actor(10, bits::BROWSER)
    });
    assert!(matches!(derive(Some(&gb), false, &fixed), Origin::Extracted { .. }));

    // Toolchain and archive tool.
    let ld = rec(&actor(50, bits::TOOLCHAIN));
    assert_eq!(
        derive(Some(&ld), false, &usb),
        Origin::LocalBuild { toolchain_exe: SHA }
    );
    let tar = rec(&actor(51, bits::ARCHIVE_TOOL));
    assert_eq!(derive(Some(&tar), false, &usb), Origin::Extracted { parent: None });

    // Removable media, then Unknown.
    let plain = rec(&actor(60, 0));
    assert_eq!(
        derive(Some(&plain), false, &usb),
        Origin::RemovableMedia {
            fs_uuid: BoundedStr::truncated("abababab-abab-abab-abab-abababababab")
        }
    );
    assert_eq!(derive(None, false, &usb), derive(Some(&plain), false, &usb));
    assert_eq!(derive(None, false, &fixed), Origin::Unknown);
    assert_eq!(derive(Some(&plain), false, &fixed), Origin::Unknown);

    // Without the creator's digest the sentinel is recorded.
    assert_eq!(
        derive_origin(&ExecFacts {
            record: Some(&ld),
            creator_sha: None,
            net_derived: false,
            media: &fixed
        }),
        Origin::LocalBuild {
            toolchain_exe: UNKNOWN_EXE
        }
    );
}

#[test]
fn removable_media_by_stack_or_udisks_mount() {
    assert_eq!(Media::of_mount("/home", false, None), Media::Fixed);
    assert_eq!(Media::of_mount("/media", false, None), Media::Fixed);
    assert_eq!(Media::of_mount("/run/media/", false, None), Media::Fixed);
    assert_eq!(Media::of_mount("/mediax/a", false, None), Media::Fixed);
    assert_eq!(
        Media::of_mount("/media/alice/USB", false, None),
        Media::Removable { fs_uuid: None }
    );
    assert_eq!(
        Media::of_mount("/mnt/x", true, Some([0; 16])),
        Media::Removable {
            fs_uuid: BoundedStr::new("00000000-0000-0000-0000-000000000000")
        }
    );
    assert_eq!(
        hyphenated_uuid([
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef
        ]),
        "12345678-9abc-def0-0123-456789abcdef"
    );
}

#[test]
fn journal_records_replaces_and_invalidates() {
    let (_d, s) = store();
    let j = OriginJournal::new(&s);
    // A creator without a role, not governed, is not recorded.
    assert!(!j.on_created(key(1), actor(40, 0), 10).unwrap());
    assert_eq!(j.record(key(1)).unwrap(), None);
    // An attribute change on an object without a record changes nothing.
    assert_eq!(
        j.on_origin_xattr(key(1), actor(11, 0), Some(b"https://x.example/".to_vec()), 11)
            .unwrap(),
        XattrOutcome::Unchanged
    );
    assert_eq!(j.record(key(1)).unwrap(), None);

    let browser = actor(10, bits::BROWSER);
    assert!(j.on_created(key(2), browser, 20).unwrap());
    assert_eq!(
        j.on_origin_xattr(key(2), browser, Some(b"https://dl.example.com/a".to_vec()), 21)
            .unwrap(),
        XattrOutcome::Captured
    );
    assert_eq!(
        j.record(key(2)).unwrap().unwrap().host(),
        BoundedStr::new("dl.example.com").as_ref()
    );
    assert_eq!(
        j.on_origin_xattr(key(2), actor(11, 0), None, 22).unwrap(),
        XattrOutcome::Invalidated
    );
    assert_eq!(j.record(key(2)).unwrap().unwrap().host, HostState::Invalidated);
    // A new inode under the same key starts a new record.
    assert!(j.on_created(key(2), governed(30), 23).unwrap());
    let rec = j.record(key(2)).unwrap().unwrap();
    assert!(rec.governed);
    assert_eq!(rec.host, HostState::Absent);
    assert_eq!(rec.tree_id, 99);
}

#[test]
fn journal_origin_uses_the_creator_digest() {
    let (_d, s) = store();
    let j = OriginJournal::new(&s);
    let browser = actor(10, bits::BROWSER);
    let mut p = Provenance::untrusted(Origin::Unknown, 1, Path::new("/usr/lib/firefox/firefox"));
    p.sha256 = Some(SHA);
    p.trust = TrustClass::PackageVerified;
    s.put_provenance(ident(10), &p).unwrap();
    j.on_created(key(2), browser, 20).unwrap();
    j.on_origin_xattr(key(2), browser, Some(b"https://dl.example.com/".to_vec()), 21)
        .unwrap();
    assert_eq!(
        j.origin_of(key(2), false, &Media::Fixed).unwrap(),
        Origin::Download {
            creator_exe: SHA,
            host: BoundedStr::new("dl.example.com")
        }
    );
    // An unknown creator digest gives the sentinel.
    j.on_created(key(3), actor(77, bits::BROWSER), 20).unwrap();
    assert!(matches!(
        j.origin_of(key(3), false, &Media::Fixed).unwrap(),
        Origin::Download {
            creator_exe: UNKNOWN_EXE,
            ..
        }
    ));
    assert_eq!(j.origin_of(key(4), false, &Media::Fixed).unwrap(), Origin::Unknown);
}

#[test]
fn first_exec_records_origin_without_touching_trust() {
    let (_d, s) = store();
    let j = OriginJournal::new(&s);
    let dl = Origin::Download {
        creator_exe: SHA,
        host: BoundedStr::new("dl.example.com"),
    };
    // A new identity gets an untrusted record with the origin.
    assert_eq!(
        j.record_first_exec(ident(5), Path::new("/home/u/Downloads/tool"), dl.clone(), 9)
            .unwrap(),
        dl
    );
    let p = s.provenance(&ident(5)).unwrap().unwrap();
    assert_eq!(
        (p.trust, p.origin.clone(), p.executed),
        (TrustClass::Untrusted, dl.clone(), true)
    );
    // A known origin is kept.
    assert_eq!(
        j.record_first_exec(ident(5), Path::new("/x"), Origin::Unknown, 10)
            .unwrap(),
        dl
    );
    // An untrusted record of unknown origin takes it.
    s.put_provenance(ident(6), &Provenance::untrusted(Origin::Unknown, 1, Path::new("/x")))
        .unwrap();
    assert_eq!(
        j.record_first_exec(ident(6), Path::new("/x"), dl.clone(), 10).unwrap(),
        dl
    );
    // A trusted record is never relabelled.
    let mut t = Provenance::untrusted(Origin::Unknown, 1, Path::new("/usr/bin/x"));
    t.trust = TrustClass::PackageVerified;
    s.put_provenance(ident(7), &t).unwrap();
    assert_eq!(
        j.record_first_exec(ident(7), Path::new("/usr/bin/x"), dl, 10).unwrap(),
        Origin::Unknown
    );
    assert_eq!(
        s.provenance(&ident(7)).unwrap().unwrap().trust,
        TrustClass::PackageVerified
    );
}

#[test]
fn lineage_root_follows_extracted_parents() {
    let (_d, s) = store();
    let j = OriginJournal::new(&s);
    let dl = Origin::Download {
        creator_exe: SHA,
        host: BoundedStr::new("dl.example.com"),
    };
    // installer (downloaded) -> payload (extracted by it) -> stage2.
    j.record_first_exec(ident(1), Path::new("/d/installer"), dl.clone(), 1)
        .unwrap();
    j.record_first_exec(
        ident(2),
        Path::new("/tmp/payload"),
        Origin::Extracted { parent: Some(ident(1)) },
        2,
    )
    .unwrap();
    j.record_first_exec(
        ident(3),
        Path::new("/tmp/stage2"),
        Origin::Extracted { parent: Some(ident(2)) },
        3,
    )
    .unwrap();
    assert_eq!(j.lineage_root(ident(3)).unwrap(), (ident(1), dl));
    // A parent without a record ends the walk at the last known identity.
    j.record_first_exec(
        ident(4),
        Path::new("/tmp/orphan"),
        Origin::Extracted {
            parent: Some(ident(40)),
        },
        4,
    )
    .unwrap();
    assert_eq!(j.lineage_root(ident(4)).unwrap().0, ident(4));
    // A self-reference and a long chain terminate.
    j.record_first_exec(
        ident(8),
        Path::new("/tmp/self"),
        Origin::Extracted { parent: Some(ident(8)) },
        4,
    )
    .unwrap();
    assert_eq!(j.lineage_root(ident(8)).unwrap().0, ident(8));
    for i in 100..120u64 {
        let parent = if i == 100 { None } else { Some(ident(i - 1)) };
        j.record_first_exec(ident(i), Path::new("/tmp/c"), Origin::Extracted { parent }, 5)
            .unwrap();
    }
    assert_eq!(
        j.lineage_root(ident(119)).unwrap().0,
        ident(119 - u64::try_from(LINEAGE_MAX_DEPTH).unwrap())
    );
    // No record at all: its own root, Unknown.
    assert_eq!(j.lineage_root(ident(500)).unwrap(), (ident(500), Origin::Unknown));
}

#[test]
fn journal_bounded_by_lru_and_thirty_days() {
    let (_d, s) = store_with(StoreLimits {
        created: 20,
        ..StoreLimits::default()
    });
    let j = OriginJournal::new(&s);
    let browser = actor(10, bits::BROWSER);
    for ino in 0..20u64 {
        j.on_created(key(ino), browser, i64::try_from(ino).unwrap()).unwrap();
    }
    // Touching an old record keeps it.
    j.on_origin_xattr(key(0), browser, Some(b"https://a.example/".to_vec()), 100)
        .unwrap();
    // Over capacity: evicted down to 95 % (19), the least recently touched first.
    j.on_created(key(20), browser, 101).unwrap();
    assert_eq!(s.created_count().unwrap(), 19);
    assert!(j.record(key(0)).unwrap().is_some());
    assert!(j.record(key(1)).unwrap().is_none());
    assert!(j.record(key(2)).unwrap().is_none());
    assert!(j.record(key(20)).unwrap().is_some());

    // Thirty days after the last touch a record is pruned.
    let day = 86_400_000;
    assert_eq!(j.prune(30 * day + 50).unwrap(), 17);
    assert_eq!(
        s.created_count().unwrap(),
        2,
        "key 0 (touched at 100) and key 20 (at 101) stay"
    );
    assert!(j.record(key(0)).unwrap().is_some());
    assert!(j.record(key(20)).unwrap().is_some());
    assert_eq!(j.prune(30 * day + 101).unwrap(), 2);
    assert_eq!(s.created_count().unwrap(), 0);
}

#[test]
fn journal_record_bounded_and_undecodable_reads_absent() {
    let mut rec = CreationRecord::created(&actor(10, bits::BROWSER), 1);
    rec.on_origin_xattr(
        &actor(10, bits::BROWSER),
        Some(format!("https://{}.example/", "a".repeat(63)).as_bytes()),
        2,
    );
    let bytes = crate::records::encode(&rec).unwrap();
    assert!(bytes.len() < 512);
    assert_eq!(crate::records::decode::<CreationRecord>(&bytes), Some(rec));
    let mut other = bytes;
    other[0] = 9;
    assert_eq!(crate::records::decode::<CreationRecord>(&other), None);
}
