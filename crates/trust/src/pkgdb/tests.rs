use super::*;
use crate::index::{ActiveAllowlist, TrustIndex};
use crate::records::GovWritten;
use crate::testutil::Fixture;

const BIN: &[u8] = b"\x7fELF fake binary body";
const ARCHIVE: &[u8] = b"!<arch>\ndebian-binary synthetic archive";

fn apt(fx: &Fixture) -> AptIndex {
    load_apt_index(&fx.root.join("var/lib/apt/lists"), &|_| false)
}

fn opts(fx: &Fixture) -> IndexOptions {
    IndexOptions {
        root: fx.root.clone(),
        owner_uid: fx.uid(),
    }
}

fn class(fx: &Fixture, rel: &str) -> TrustClass {
    let idx = TrustIndex::new(&fx.store, ActiveAllowlist::default());
    let id = fx.table.identity(&fx.open(rel)).unwrap();
    idx.classify(&id, 1000).unwrap().class
}

fn baseline_index(fx: &Fixture, pkgs: &[InstalledPackage]) -> IndexCounts {
    index_packages(&fx.store, &fx.table, &fx.sets, pkgs, &opts(fx), &IndexMode::Baseline).unwrap()
}

#[test]
fn apt_index_reads_signed_packages_only() {
    let mut fx = Fixture::new();
    fx.apt_entry("tool", "1.0", ARCHIVE);
    let index = apt(&fx);
    let key = ("tool".to_owned(), "1.0".to_owned(), "amd64".to_owned());
    assert!(index.packages.contains_key(&key));
    assert_eq!(index.by_sha.get(&Sha256::digest(ARCHIVE)), Some(&key));
    // A Packages file that does not match the InRelease digest is ignored.
    let lists = fx.root.join("var/lib/apt/lists");
    let name = "deb.example.org_debian_dists_stable_main_binary-amd64_Packages";
    let mut text = std::fs::read_to_string(lists.join(name)).unwrap();
    text.push_str("Package: injected\nVersion: 9\nArchitecture: amd64\nSHA256: 00\n\n");
    std::fs::write(lists.join(name), text).unwrap();
    assert!(apt(&fx).packages.is_empty());
    // Lists written by a governed process are ignored.
    let mut fx = Fixture::new();
    fx.apt_entry("tool", "1.0", ARCHIVE);
    let index = load_apt_index(&fx.root.join("var/lib/apt/lists"), &|p| p.ends_with("_InRelease"));
    assert!(index.packages.is_empty());
}

#[test]
fn package_digest_mismatch_is_untrusted() {
    let mut fx = Fixture::new();
    fx.apt_entry("tool", "1.0", ARCHIVE);
    fx.dpkg("tool", "1.0", &[("usr/bin/tool", BIN)], Some(b"the packaged content"));
    let pkgs = dpkg_packages(&fx.root, &apt(&fx));
    assert!(pkgs.first().unwrap().signed_origin);
    let counts = baseline_index(&fx, &pkgs);
    assert_eq!((counts.files, counts.verified), (1, 0));
    assert_eq!(class(&fx, "usr/bin/tool"), TrustClass::Untrusted);
    let id = fx.table.identity(&fx.open("usr/bin/tool")).unwrap();
    assert_eq!(fx.store.provenance(&id).unwrap().unwrap().reason, TrustReason::Modified);
}

#[test]
fn package_file_writable_by_group_is_untrusted() {
    let mut fx = Fixture::new();
    fx.apt_entry("tool", "1.0", ARCHIVE);
    fx.dpkg(
        "tool",
        "1.0",
        &[("usr/bin/tool", BIN), ("usr/bin/other", b"other")],
        None,
    );
    crate::testutil::set_mode(&fx.root.join("usr/bin/other"), 0o775);
    baseline_index(&fx, &dpkg_packages(&fx.root, &apt(&fx)));
    assert_eq!(class(&fx, "usr/bin/tool"), TrustClass::PackageVerified);
    assert_eq!(class(&fx, "usr/bin/other"), TrustClass::Untrusted);
}

#[test]
fn local_deb_install_files_untrusted() {
    // `dpkg -i ./zoom.deb`: installed, digests match, but no signed index
    // lists the package.
    let mut fx = Fixture::new();
    fx.apt_entry("other", "2.0", ARCHIVE);
    fx.dpkg("zoom", "5.0", &[("opt/zoom/zoom", BIN)], None);
    let pkgs = dpkg_packages(&fx.root, &apt(&fx));
    assert!(!pkgs.first().unwrap().signed_origin);
    let counts = baseline_index(&fx, &pkgs);
    assert_eq!((counts.files, counts.verified), (1, 0));
    assert_eq!(class(&fx, "opt/zoom/zoom"), TrustClass::Untrusted);
    // The same name at another version in the index does not help.
    let mut fx = Fixture::new();
    fx.apt_entry("zoom", "4.0", ARCHIVE);
    fx.dpkg("zoom", "5.0", &[("opt/zoom/zoom", BIN)], None);
    baseline_index(&fx, &dpkg_packages(&fx.root, &apt(&fx)));
    assert_eq!(class(&fx, "opt/zoom/zoom"), TrustClass::Untrusted);
}

#[test]
fn local_deb_scripts_recorded_untrusted() {
    let mut fx = Fixture::new();
    fx.dpkg("zoom", "5.0", &[("opt/zoom/zoom", BIN)], None);
    let script = fx.file("var/lib/dpkg/info/zoom.postinst", b"#!/bin/sh\nlocal postinst\n");
    baseline_index(&fx, &dpkg_packages(&fx.root, &apt(&fx)));
    let rec = fx
        .store
        .pkg_script(Sha256::digest(&std::fs::read(script).unwrap()))
        .unwrap()
        .unwrap();
    assert!(!rec.signed_origin);
    assert_eq!(rec.kind, ScriptKind::Maintainer);
}

#[test]
fn makepkg_pacman_u_files_untrusted() {
    let fx = Fixture::new();
    fx.pacman("yay", "12.0-1", "none", &[("usr/bin/yay", BIN)]);
    let pkgs = pacman_packages(&fx.root);
    assert_eq!(pkgs.len(), 1);
    let pkg = pkgs.first().unwrap();
    assert!(!pkg.signed_origin);
    assert_eq!(pkg.files.len(), 1);
    let counts = baseline_index(&fx, &pkgs);
    assert_eq!((counts.files, counts.verified), (1, 0));
    assert_eq!(class(&fx, "usr/bin/yay"), TrustClass::Untrusted);
}

#[test]
fn repo_signed_package_still_package_verified() {
    let mut fx = Fixture::new();
    fx.pacman(
        "bash",
        "5.2-1",
        "pgp",
        &[("usr/bin/bash", BIN), ("usr/share/doc/bash dir/x", b"doc")],
    );
    fx.apt_entry("coreutils", "9.4", ARCHIVE);
    fx.dpkg("coreutils", "9.4", &[("usr/bin/ls", b"\x7fELF ls")], None);
    let mut pkgs = pacman_packages(&fx.root);
    pkgs.extend(dpkg_packages(&fx.root, &apt(&fx)));
    let counts = baseline_index(&fx, &pkgs);
    assert_eq!((counts.files, counts.verified), (3, 3));
    assert_eq!(class(&fx, "usr/bin/bash"), TrustClass::PackageVerified);
    assert_eq!(class(&fx, "usr/share/doc/bash dir/x"), TrustClass::PackageVerified);
    assert_eq!(class(&fx, "usr/bin/ls"), TrustClass::PackageVerified);
    // Identity bits come with the trusted identity.
    let id = fx.table.identity(&fx.open("usr/bin/bash")).unwrap();
    let bits = fx.store.provenance(&id).unwrap().unwrap().bits;
    assert_ne!(bits & crate::provenance::bits::SHELL, 0);
    // Re-indexing on a database change by a trusted manager keeps it.
    let links = ArchiveLinks::default();
    let change = IndexMode::Change {
        writer: DbWriter::Trusted,
        writer_tgid: 1,
        links: &links,
    };
    index_packages(&fx.store, &fx.table, &fx.sets, &pkgs, &opts(&fx), &change).unwrap();
    assert_eq!(class(&fx, "usr/bin/bash"), TrustClass::PackageVerified);
    assert_eq!(class(&fx, "usr/bin/ls"), TrustClass::PackageVerified);
}

#[test]
fn governed_manager_change_marks_packages_untrusted() {
    // X-12: a database change by a governed package manager.
    let fx = Fixture::new();
    fx.pacman("bash", "5.2-1", "pgp", &[("usr/bin/bash", BIN)]);
    let pkgs = pacman_packages(&fx.root);
    let links = ArchiveLinks::default();
    let change = IndexMode::Change {
        writer: DbWriter::Governed { tree_id: 3 },
        writer_tgid: 1,
        links: &links,
    };
    index_packages(&fx.store, &fx.table, &fx.sets, &pkgs, &opts(&fx), &change).unwrap();
    assert_eq!(class(&fx, "usr/bin/bash"), TrustClass::Untrusted);
}

#[test]
fn apt_method_downloaded_archive_verified_before_dpkg_open() {
    let mut fx = Fixture::new();
    fx.apt_entry("tool", "1.0", ARCHIVE);
    let index = apt(&fx);
    // The apt method wrote the archive into the cache; the indexer verifies
    // it at close-write, before dpkg opens it.
    fx.file("var/cache/apt/archives/tool_1.0_amd64.deb", ARCHIVE);
    let file = fx.open("var/cache/apt/archives/tool_1.0_amd64.deb");
    let path = Path::new("/var/cache/apt/archives/tool_1.0_amd64.deb");
    let rec = verify_archive(&fx.store, &fx.table, &index, &file, path, false)
        .unwrap()
        .unwrap();
    assert_eq!(rec.package.as_str(), "tool");
    assert_eq!(rec.sha256, Sha256::digest(ARCHIVE));
    let obj = fx.table.obj_key(&file).unwrap();
    assert_eq!(fx.store.pkgfile(obj).unwrap(), Some(rec));
    // An archive whose hash no signed index lists is not added.
    fx.file("var/cache/apt/archives/evil.deb", b"tampered archive");
    let file = fx.open("var/cache/apt/archives/evil.deb");
    assert_eq!(
        verify_archive(&fx.store, &fx.table, &index, &file, path, false).unwrap(),
        Err(ArchiveRefusal::NoMatch)
    );
    assert!(fx.store.pkgfile(fx.table.obj_key(&file).unwrap()).unwrap().is_none());
    // A matching archive a governed process wrote is never added.
    fx.file("var/cache/apt/archives/copy.deb", ARCHIVE);
    let file = fx.open("var/cache/apt/archives/copy.deb");
    let obj = fx.table.obj_key(&file).unwrap();
    fx.store
        .record_gov_written(obj, GovWritten { tree_id: 4, at_ms: 1 })
        .unwrap();
    assert_eq!(
        verify_archive(&fx.store, &fx.table, &index, &file, path, false).unwrap(),
        Err(ArchiveRefusal::GovWritten)
    );
    // Nothing in the managers' own database paths.
    assert_eq!(
        verify_archive(
            &fx.store,
            &fx.table,
            &index,
            &file,
            Path::new("/var/lib/dpkg/x.deb"),
            false
        )
        .unwrap(),
        Err(ArchiveRefusal::ManagerPath)
    );
}

#[test]
fn pkgfile_verify_refused_while_writer_open() {
    let mut fx = Fixture::new();
    fx.apt_entry("tool", "1.0", ARCHIVE);
    fx.file("var/cache/apt/archives/partial/tool.deb", ARCHIVE);
    let file = fx.open("var/cache/apt/archives/partial/tool.deb");
    let path = Path::new("/var/cache/apt/archives/partial/tool.deb");
    assert_eq!(
        verify_archive(&fx.store, &fx.table, &apt(&fx), &file, path, true).unwrap(),
        Err(ArchiveRefusal::WriterOpen)
    );
    assert!(fx.store.pkgfile(fx.table.obj_key(&file).unwrap()).unwrap().is_none());
}

#[test]
fn apt_package_verified_requires_verified_archive() {
    let mut fx = Fixture::new();
    fx.apt_entry("tool", "1.0", ARCHIVE);
    // Baseline with nothing installed.
    baseline_index(&fx, &dpkg_packages(&fx.root, &apt(&fx)));
    // dpkg (tgid 500) installs `tool` after the baseline without having
    // opened a verified archive (`dpkg -i` of a rebuilt archive with the
    // same name and version).
    fx.dpkg("tool", "1.0", &[("usr/bin/tool", BIN)], None);
    let pkgs = dpkg_packages(&fx.root, &apt(&fx));
    assert!(pkgs.first().unwrap().signed_origin);
    let mut links = ArchiveLinks::default();
    let change = |links: &ArchiveLinks| {
        let mode = IndexMode::Change {
            writer: DbWriter::Trusted,
            writer_tgid: 500,
            links,
        };
        index_packages(&fx.store, &fx.table, &fx.sets, &pkgs, &opts(&fx), &mode).unwrap()
    };
    assert_eq!(change(&links).verified, 0);
    assert_eq!(class(&fx, "usr/bin/tool"), TrustClass::Untrusted);
    // The verified cached archive, opened by another dpkg process, does not
    // count.
    fx.file("var/cache/apt/archives/tool_1.0_amd64.deb", ARCHIVE);
    let file = fx.open("var/cache/apt/archives/tool_1.0_amd64.deb");
    let path = Path::new("/var/cache/apt/archives/tool_1.0_amd64.deb");
    verify_archive(&fx.store, &fx.table, &apt(&fx), &file, path, false)
        .unwrap()
        .unwrap();
    let archive = fx.table.obj_key(&file).unwrap();
    links.record_open(501, archive);
    assert_eq!(change(&links).verified, 0);
    assert_eq!(class(&fx, "usr/bin/tool"), TrustClass::Untrusted);
    // Opened by this dpkg (recorded at the hold): package-verified.
    links.record_open(500, archive);
    assert_eq!(change(&links).verified, 1);
    assert_eq!(class(&fx, "usr/bin/tool"), TrustClass::PackageVerified);
    links.forget(500);
}

#[test]
fn rpm_query_output_parsed_with_keyring() {
    let sha = Sha256::digest(b"bash binary").to_hex();
    let out = format!(
        "bash\t5.2-1.fc40\tx86_64\t(none)\tRSA/SHA256, Mon 01 Jan 2024, Key ID 0727707ea15b79cc\t8\t/usr/bin/bash\t{sha}\n\
         local\t1.0-1\tx86_64\t(none)\t(none)\t8\t/usr/bin/local\t{sha}\n\
         gpg-pubkey\ta15b79cc-1\t(none)\t(none)\t(none)\t(none)\t(none)\t(none)\n"
    );
    let keyring: std::collections::HashSet<String> = ["a15b79cc".to_owned()].into_iter().collect();
    let pkgs = rpm_packages_from_query(&out, &keyring);
    assert_eq!(pkgs.len(), 2);
    let bash = pkgs.iter().find(|p| p.name == "bash").unwrap();
    assert!(bash.signed_origin);
    assert_eq!(
        bash.files.first().unwrap().1,
        Some(FileDigest::Sha256(Sha256::digest(b"bash binary")))
    );
    assert!(!pkgs.iter().find(|p| p.name == "local").unwrap().signed_origin);
}

#[test]
fn apk_packages_never_signed() {
    let fx = Fixture::new();
    fx.file(
        "lib/apk/db/installed",
        b"P:busybox\nV:1.36\nA:x86_64\nF:bin\nR:busybox\n\nP:musl\nV:1.2\nA:x86_64\n",
    );
    fx.file("bin/busybox", BIN);
    let pkgs = apk_packages(&fx.root);
    assert_eq!(pkgs.len(), 2);
    assert!(pkgs.iter().all(|p| !p.signed_origin));
    baseline_index(&fx, &pkgs);
    assert_eq!(class(&fx, "bin/busybox"), TrustClass::Untrusted);
}
