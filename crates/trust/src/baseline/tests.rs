// Clippy does not treat the `cfg(all(test, unix))` gate as a test context.
#![allow(clippy::unwrap_used)]

use std::time::Duration;

use super::*;
use crate::bounded::Sha256;
use crate::index::{ActiveAllowlist, Classification, TrustIndex};
use crate::provenance::bits;
use crate::testutil::Fixture;

const MARKER: &[u8] = b"ORIGIN-URL-MARKER";

/// The scanner stand-in: files containing `DETECT-ME` are detected, files
/// containing `CANNOT-SCAN` are incomplete.
fn scan(file: &File, _path: &Path) -> ScanOutcome {
    let body = read_descriptor(file);
    let has = |needle: &[u8]| body.windows(needle.len()).any(|w| w == needle);
    if has(b"DETECT-ME") {
        ScanOutcome::Detected
    } else if has(b"CANNOT-SCAN") {
        ScanOutcome::Incomplete
    } else {
        ScanOutcome::Clean
    }
}

/// The whole content of `file` from offset 0, as the engine reads it.
fn read_descriptor(file: &File) -> Vec<u8> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = file.try_clone().unwrap();
    f.seek(SeekFrom::Start(0)).unwrap();
    let mut body = Vec::new();
    f.read_to_end(&mut body).unwrap();
    body
}

/// Stands in for the xattr where the test filesystem has no user xattrs.
fn marker_probe(file: &File) -> bool {
    let mut body = Vec::new();
    let _ = std::io::Read::read_to_end(&mut &*file, &mut body);
    body.windows(MARKER.len()).any(|w| w == MARKER)
}

const fn no_origin(_file: &File) -> bool {
    false
}

fn opts(fx: &Fixture, homes: &[&str], started_ms: i64) -> BaselineOptions {
    BaselineOptions {
        root: fx.root.clone(),
        homes: homes.iter().map(|h| fx.root.join(h)).collect(),
        started_ms,
        id: 1,
        max_file: 1 << 20,
        package_owner_uid: fx.uid(),
        packages: true,
        rpm: None,
        child_governance: None,
        write_gen: crate::writegen::none(),
    }
}

fn class(fx: &Fixture, rel: &str) -> Classification {
    let idx = TrustIndex::new(&fx.store, ActiveAllowlist::default());
    let id = fx.table.identity(&fx.open(rel)).unwrap();
    idx.classify(&id, 1000).unwrap()
}

/// A start time after every file written so far.
fn start_after_files() -> i64 {
    std::thread::sleep(Duration::from_millis(60));
    let t = crate::now_ms();
    std::thread::sleep(Duration::from_millis(60));
    t
}

fn run_with(fx: &Fixture, o: &BaselineOptions, probe: OriginProbe) -> BaselineRecord {
    let mut seen = 0;
    let rec = run(&fx.store, &fx.table, &fx.sets, o, &scan, probe, &mut |_| seen += 1).unwrap();
    assert!(seen > 0);
    rec
}

#[test]
fn baseline_skips_detected_files() {
    let fx = Fixture::new();
    fx.file("usr/local/bin/good", b"#!/bin/sh\necho good\n");
    fx.file("usr/local/bin/bad", b"#!/bin/sh\nDETECT-ME\n");
    fx.file("opt/app/lib/libx.so", b"\x7fELF CANNOT-SCAN");
    fx.file("opt/app/README", b"plain text, not code");
    crate::testutil::set_mode(&fx.root.join("opt/app/README"), 0o644);
    let started = start_after_files();
    let rec = run_with(&fx, &opts(&fx, &[], started), no_origin);
    assert_eq!(rec.inspected, 3);
    assert_eq!(rec.learned, 1);
    assert_eq!(rec.skipped_detected, 1);
    assert_eq!(rec.skipped_incomplete, 1);
    assert!(rec.finished_ms.is_some());
    assert_eq!(fx.store.baseline().unwrap(), Some(rec));

    let good = class(&fx, "usr/local/bin/good");
    assert_eq!((good.class, good.reason), (TrustClass::Learned, TrustReason::Learned));
    assert!(matches!(
        good.provenance.unwrap().origin,
        Origin::Baseline { baseline_id: 1 }
    ));
    let bad = class(&fx, "usr/local/bin/bad");
    assert_eq!(
        (bad.class, bad.reason),
        (TrustClass::Untrusted, TrustReason::BaselineDetected)
    );
    assert_eq!(class(&fx, "opt/app/lib/libx.so").class, TrustClass::Untrusted);
    // Prevalence records the sighting with its verdict.
    let prev = fx
        .store
        .prevalence(Sha256::digest(b"#!/bin/sh\nDETECT-ME\n"))
        .unwrap()
        .unwrap();
    assert_eq!(prev.last_verdict, Some(Verdict::Malicious));
    assert_eq!(prev.paths.iter().next().unwrap().as_str(), "/usr/local/bin/bad");
}

#[test]
fn learned_excludes_downloads_and_post_baseline_ctime() {
    let fx = Fixture::new();
    fx.file("home/alice/.local/bin/old", b"#!/bin/sh\nold\n");
    fx.file("home/alice/Downloads/installer.sh", b"#!/bin/sh\ndownloaded\n");
    fx.file("tmp/dropper", b"#!/bin/sh\ntmp\n");
    // A home inside an application location: its Downloads and caches are
    // still excluded.
    fx.file("opt/homes/bob/Downloads/tool", b"#!/bin/sh\nbob download\n");
    fx.file("opt/homes/bob/.cache/x/run.sh", b"#!/bin/sh\ncache\n");
    fx.file("opt/homes/bob/.mozilla/p/ext.js", b"cache js");
    fx.file("opt/tool/bin/tool", b"#!/bin/sh\ntool\n");
    let started = start_after_files();
    fx.file("home/alice/.local/bin/new", b"#!/bin/sh\nwritten after the start\n");
    let rec = run_with(&fx, &opts(&fx, &["home/alice", "opt/homes/bob"], started), no_origin);
    assert_eq!(class(&fx, "home/alice/.local/bin/old").class, TrustClass::Learned);
    assert_eq!(class(&fx, "opt/tool/bin/tool").class, TrustClass::Learned);
    for rel in [
        "home/alice/.local/bin/new",
        "home/alice/Downloads/installer.sh",
        "tmp/dropper",
        "opt/homes/bob/Downloads/tool",
        "opt/homes/bob/.cache/x/run.sh",
        "opt/homes/bob/.mozilla/p/ext.js",
    ] {
        assert_eq!(class(&fx, rel).class, TrustClass::Untrusted, "{rel}");
    }
    assert_eq!(rec.learned, 2);
    assert_eq!(rec.skipped_not_eligible, 1);
}

#[test]
fn learned_excludes_origin_url_xattr() {
    let fx = Fixture::new();
    fx.file("usr/local/bin/plain", b"#!/bin/sh\nplain\n");
    let tagged = fx.file("usr/local/bin/fetched", b"#!/bin/sh\nfetched ORIGIN-URL-MARKER\n");
    // The real attribute where the filesystem supports user xattrs.
    let file = File::open(&tagged).unwrap();
    let real = rustix::fs::fsetxattr(
        &file,
        ORIGIN_URL_XATTR,
        b"https://example.org/x",
        rustix::fs::XattrFlags::empty(),
    )
    .is_ok();
    if real {
        assert!(has_origin_url(&file));
        assert!(!has_origin_url(&fx.open("usr/local/bin/plain")));
    }
    let probe: OriginProbe = if real { has_origin_url } else { marker_probe };
    let started = start_after_files();
    let rec = run_with(&fx, &opts(&fx, &[], started), probe);
    assert_eq!(class(&fx, "usr/local/bin/plain").class, TrustClass::Learned);
    assert_eq!(class(&fx, "usr/local/bin/fetched").class, TrustClass::Untrusted);
    assert_eq!((rec.learned, rec.skipped_not_eligible), (1, 1));
}

#[test]
fn interp_bit_for_learned_home_interpreter() {
    let fx = Fixture::new();
    fx.file("home/alice/.pyenv/versions/3.12.1/bin/python3.12", b"\x7fELF python");
    fx.file("home/alice/.nvm/versions/node/v22.0.0/bin/node", b"\x7fELF node");
    fx.file("home/alice/.local/bin/mytool", b"\x7fELF tool");
    let started = start_after_files();
    run_with(&fx, &opts(&fx, &["home/alice"], started), no_origin);
    let bits_of = |rel: &str| {
        let c = class(&fx, rel);
        assert_eq!(c.class, TrustClass::Learned, "{rel}");
        c.provenance.unwrap().bits
    };
    assert_ne!(
        bits_of("home/alice/.pyenv/versions/3.12.1/bin/python3.12") & bits::INTERP,
        0
    );
    assert_ne!(
        bits_of("home/alice/.nvm/versions/node/v22.0.0/bin/node") & bits::INTERP,
        0
    );
    assert_eq!(bits_of("home/alice/.local/bin/mytool") & bits::INTERP, 0);
}

#[test]
fn baseline_indexes_packages_and_cached_archives() {
    let mut fx = Fixture::new();
    fx.apt_entry("tool", "1.0", b"cached archive");
    fx.apt_entry("lib", "2.0", b"other archive");
    fx.dpkg("tool", "1.0", &[("usr/bin/tool", b"\x7fELF tool")], None);
    fx.file("var/cache/apt/archives/lib_2.0_amd64.deb", b"other archive");
    fx.file("var/cache/apt/archives/junk.deb", b"junk");
    let started = start_after_files();
    let rec = run_with(&fx, &opts(&fx, &[], started), no_origin);
    assert_eq!(
        (rec.package_files, rec.package_verified, rec.package_archives_verified),
        (1, 1, 1)
    );
    assert_eq!(class(&fx, "usr/bin/tool").class, TrustClass::PackageVerified);
    // A learned walk never downgrades a package-verified identity.
    assert_eq!(rec.learned, 0);
}

/// Audit M8: the scanner sees the descriptor the baseline keys. Malware
/// that renames its directory away during the scan and puts a clean decoy
/// at the same path is still detected, and neither the detected file nor
/// the decoy is learned.
#[test]
fn decoy_swap_during_scan_is_not_learned() {
    let fx = Fixture::new();
    fx.file("usr/local/bin/tool", b"#!/bin/sh\nDETECT-ME\n");
    let started = start_after_files();
    let o = opts(&fx, &[], started);
    let bin = fx.root.join("usr/local/bin");
    let moved = fx.root.join("usr/local/moved");
    let swapped = std::cell::Cell::new(false);
    let swapping_scan = |file: &File, path: &Path| -> ScanOutcome {
        if !swapped.replace(true) {
            std::fs::rename(&bin, &moved).unwrap();
            std::fs::create_dir_all(&bin).unwrap();
            std::fs::write(bin.join("tool"), b"#!/bin/sh\necho clean decoy\n").unwrap();
        }
        scan(file, path)
    };
    let rec = run(
        &fx.store,
        &fx.table,
        &fx.sets,
        &o,
        &swapping_scan,
        no_origin,
        &mut |_| {},
    )
    .unwrap();
    assert_eq!(rec.learned, 0);
    assert_eq!(rec.skipped_detected, 1);
    let original = fx.table.identity(&File::open(moved.join("tool")).unwrap()).unwrap();
    let idx = TrustIndex::new(&fx.store, ActiveAllowlist::default());
    assert_eq!(idx.classify(&original, 0).unwrap().class, TrustClass::Untrusted);
    assert_eq!(class(&fx, "usr/local/bin/tool").class, TrustClass::Untrusted);
}

/// Revision 6.1, G1: a generation that moves between the read before the
/// hash and the re-read after the insert leaves the file unlearned.
#[test]
fn baseline_insert_racing_a_write_is_not_learned() {
    use std::sync::atomic::{AtomicU64, Ordering};
    #[derive(Debug)]
    struct Moving(AtomicU64, AtomicU64);
    impl crate::writegen::WriteGenSource for Moving {
        fn generation(&self, _f: &File, _o: crate::ObjKey) -> std::io::Result<Option<u64>> {
            Ok(Some(self.0.fetch_add(1, Ordering::SeqCst)))
        }

        fn lookup_generation(&self, _f: &File, _o: crate::ObjKey) -> std::io::Result<Option<u64>> {
            Ok(Some(self.0.load(Ordering::SeqCst)))
        }

        fn release_unused(&self, _f: &File, _o: crate::ObjKey) {
            self.1.fetch_add(1, Ordering::SeqCst);
        }
    }
    let fx = Fixture::new();
    fx.file("usr/local/bin/good", b"#!/bin/sh\necho good\n");
    let started = start_after_files();
    let mut o = opts(&fx, &[], started);
    let source = std::sync::Arc::new(Moving(AtomicU64::new(1), AtomicU64::new(0)));
    o.write_gen = source.clone();
    let rec = run_with(&fx, &o, no_origin);
    assert_eq!(rec.learned, 0);
    assert_eq!(class(&fx, "usr/local/bin/good").class, TrustClass::Untrusted);
    // The taken-back insert gave its write-generation reservation back.
    assert_eq!(source.1.load(Ordering::SeqCst), 1);
}

/// The service's re-import after a package-database change: an unchanged
/// package keeps `package-verified`, a dpkg package installed since then
/// without a verified archive linked to its dpkg stays untrusted (R3-5,
/// F-4), and the stored baseline record is not touched.
#[test]
fn reindex_after_change_keeps_unchanged_and_refuses_unlinked_dpkg() {
    let mut fx = Fixture::new();
    fx.apt_entry("tool", "1.0", b"cached archive");
    fx.dpkg("tool", "1.0", &[("usr/bin/tool", b"\x7fELF tool")], None);
    let started = start_after_files();
    let o = opts(&fx, &[], started);
    let base = run_with(&fx, &o, no_origin);
    assert_eq!(class(&fx, "usr/bin/tool").class, TrustClass::PackageVerified);

    fx.apt_entry("newtool", "2.0", b"new archive");
    fx.dpkg("newtool", "2.0", &[("usr/bin/newtool", b"\x7fELF new")], None);
    let links = crate::pkgdb::ArchiveLinks::default();
    let mode = IndexMode::Change {
        writer: crate::records::DbWriter::Trusted,
        writer_tgid: 0,
        links: &links,
    };
    let rec = reindex_system_packages(&fx.store, &fx.table, &fx.sets, &o, &mode).unwrap();
    assert_eq!((rec.package_files, rec.package_verified), (2, 1));
    assert_eq!(rec.learned, 0);
    assert_eq!(class(&fx, "usr/bin/tool").class, TrustClass::PackageVerified);
    assert_eq!(class(&fx, "usr/bin/newtool").class, TrustClass::Untrusted);
    assert_eq!(fx.store.baseline().unwrap(), Some(base));
}

#[test]
fn flatpak_active_deployments_are_package_verified() {
    let fx = Fixture::new();
    let new = "a".repeat(64);
    let old = "b".repeat(64);
    let app = "var/lib/flatpak/app/org.mozilla.firefox/x86_64/stable";
    let rt = "var/lib/flatpak/runtime/org.freedesktop.Platform/x86_64/24.08";
    fx.file(
        &format!("{app}/{new}/files/lib/firefox/firefox"),
        b"\x7fELF firefox new",
    );
    fx.file(
        &format!("{app}/{old}/files/lib/firefox/firefox"),
        b"\x7fELF firefox old",
    );
    fx.file(&format!("{rt}/{new}/files/bin/python3.12"), b"\x7fELF python");
    fx.file(&format!("{rt}/{new}/files/bin/planted"), b"\x7fELF planted");
    std::os::unix::fs::symlink(&new, fx.root.join(app).join("active")).unwrap();
    std::os::unix::fs::symlink(&new, fx.root.join(rt).join("active")).unwrap();
    let planted = fx
        .table
        .identity(&fx.open(&format!("{rt}/{new}/files/bin/planted")))
        .unwrap();
    fx.store
        .record_gov_written(planted.obj, crate::records::GovWritten { tree_id: 7, at_ms: 1 })
        .unwrap();
    let o = opts(&fx, &[], start_after_files());
    let mut rec = BaselineRecord::default();
    index_flatpak(&fx.store, &fx.table, &fx.sets, &o, &mut rec).unwrap();
    assert_eq!(rec.package_verified, 2, "{rec:?}");
    let firefox = class(&fx, &format!("{app}/{new}/files/lib/firefox/firefox"));
    assert_eq!(firefox.class, TrustClass::PackageVerified);
    assert!(matches!(firefox.provenance.unwrap().origin, Origin::AppStore { .. }));
    let python = class(&fx, &format!("{rt}/{new}/files/bin/python3.12"));
    assert_ne!(python.provenance.unwrap().bits & bits::INTERP, 0);
    assert_eq!(
        class(&fx, &format!("{app}/{old}/files/lib/firefox/firefox")).class,
        TrustClass::Untrusted
    );
    assert_eq!(
        class(&fx, &format!("{rt}/{new}/files/bin/planted")).class,
        TrustClass::Untrusted
    );
    // A second run hashes nothing already trusted.
    let mut again = BaselineRecord::default();
    index_flatpak(&fx.store, &fx.table, &fx.sets, &o, &mut again).unwrap();
    assert_eq!(again.package_verified, 0);
}

#[test]
fn flatpak_deployment_writable_by_others_is_not_trusted() {
    let fx = Fixture::new();
    let new = "c".repeat(64);
    let app = "var/lib/flatpak/app/org.example.App/x86_64/stable";
    fx.file(&format!("{app}/{new}/files/bin/app"), b"\x7fELF app");
    std::os::unix::fs::symlink(&new, fx.root.join(app).join("active")).unwrap();
    crate::testutil::set_mode(&fx.root.join(app), 0o777);
    let o = opts(&fx, &[], start_after_files());
    let mut rec = BaselineRecord::default();
    index_flatpak(&fx.store, &fx.table, &fx.sets, &o, &mut rec).unwrap();
    assert_eq!(rec.package_verified, 0);
    assert_eq!(
        class(&fx, &format!("{app}/{new}/files/bin/app")).class,
        TrustClass::Untrusted
    );
}

#[test]
fn flatpak_user_installation_is_package_verified() {
    let fx = Fixture::new();
    let new = "d".repeat(64);
    let rt = "home/alice/.local/share/flatpak/runtime/org.gnome.Platform/x86_64/47";
    fx.file(&format!("{rt}/{new}/files/lib/libgtk-4.so.1"), b"\x7fELF gtk");
    std::os::unix::fs::symlink(&new, fx.root.join(rt).join("active")).unwrap();
    let o = opts(&fx, &["home/alice"], start_after_files());
    let mut rec = BaselineRecord::default();
    index_flatpak(&fx.store, &fx.table, &fx.sets, &o, &mut rec).unwrap();
    assert_eq!(rec.package_verified, 1, "{rec:?}");
    assert_eq!(
        class(&fx, &format!("{rt}/{new}/files/lib/libgtk-4.so.1")).class,
        TrustClass::PackageVerified
    );
}
