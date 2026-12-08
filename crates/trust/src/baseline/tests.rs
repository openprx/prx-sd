use std::time::Duration;

use super::*;
use crate::bounded::Sha256;
use crate::index::{ActiveAllowlist, Classification, TrustIndex};
use crate::provenance::bits;
use crate::testutil::Fixture;

const MARKER: &[u8] = b"ORIGIN-URL-MARKER";

/// The scanner stand-in: files containing `DETECT-ME` are detected, files
/// containing `CANNOT-SCAN` are incomplete.
fn scan(path: &Path) -> ScanOutcome {
    let body = std::fs::read(path).unwrap_or_default();
    let has = |needle: &[u8]| body.windows(needle.len()).any(|w| w == needle);
    if has(b"DETECT-ME") {
        ScanOutcome::Detected
    } else if has(b"CANNOT-SCAN") {
        ScanOutcome::Incomplete
    } else {
        ScanOutcome::Clean
    }
}

/// Stands in for the xattr where the test filesystem has no user xattrs.
fn marker_probe(file: &File) -> bool {
    let mut body = Vec::new();
    let _ = std::io::Read::read_to_end(&mut &*file, &mut body);
    body.windows(MARKER.len()).any(|w| w == MARKER)
}

fn no_origin(_file: &File) -> bool {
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
