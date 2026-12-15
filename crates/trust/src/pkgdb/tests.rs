#![allow(clippy::indexing_slicing)]
// Clippy does not treat the `cfg(all(test, unix))` gate as a test context.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::index::{ActiveAllowlist, TrustIndex};
use crate::records::GovWritten;
use crate::testutil::Fixture;
use crate::writegen::NoWriteGen;

const BIN: &[u8] = b"\x7fELF fake binary body";
const ARCHIVE: &[u8] = b"!<arch>\ndebian-binary synthetic archive";

fn apt(fx: &Fixture) -> AptIndex {
    load_apt_index(&fx.root, &|_| false)
}

fn opts(fx: &Fixture) -> IndexOptions {
    IndexOptions {
        root: fx.root.clone(),
        owner_uid: fx.uid(),
        write_gen: crate::writegen::none(),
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
    // Lists written by a governed process are ignored. The predicate gets
    // the full path; `Path::ends_with` compares whole components, so the
    // file name is matched as text.
    let governed =
        |suffix: &'static str| move |p: &Path| p.file_name().is_some_and(|n| n.to_string_lossy().ends_with(suffix));
    let mut fx = Fixture::new();
    fx.apt_entry("tool", "1.0", ARCHIVE);
    assert!(!load_apt_index(&fx.root, &governed("_nothing")).packages.is_empty());
    assert!(load_apt_index(&fx.root, &governed("_InRelease")).packages.is_empty());
    assert!(load_apt_index(&fx.root, &governed("_Packages")).packages.is_empty());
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
    let rec = verify_archive(&fx.store, &fx.table, &index, &NoWriteGen, &file, path, false)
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
        verify_archive(&fx.store, &fx.table, &index, &NoWriteGen, &file, path, false).unwrap(),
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
        verify_archive(&fx.store, &fx.table, &index, &NoWriteGen, &file, path, false).unwrap(),
        Err(ArchiveRefusal::GovWritten)
    );
    // Nothing in the managers' own database paths.
    assert_eq!(
        verify_archive(
            &fx.store,
            &fx.table,
            &index,
            &NoWriteGen,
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
        verify_archive(&fx.store, &fx.table, &apt(&fx), &NoWriteGen, &file, path, true).unwrap(),
        Err(ArchiveRefusal::WriterOpen)
    );
    assert!(fx.store.pkgfile(fx.table.obj_key(&file).unwrap()).unwrap().is_none());
}

/// B0-L1 audit R2-S6: archive verification follows the write-generation
/// protocol. A generation that moves between the read before hashing and
/// the re-read after the insert, or a failed read (the kernel's table is
/// full), leaves no `pkgfile` entry.
#[test]
fn archive_verification_uses_write_generation() {
    #[derive(Debug)]
    struct Moving(parking_lot::Mutex<Vec<std::io::Result<Option<u64>>>>);
    impl WriteGenSource for Moving {
        fn generation(&self, _f: &File, _o: crate::key::ObjKey) -> std::io::Result<Option<u64>> {
            let mut left = self.0.lock();
            if left.is_empty() { Ok(Some(1)) } else { left.remove(0) }
        }

        fn lookup_generation(&self, _f: &File, _o: crate::key::ObjKey) -> std::io::Result<Option<u64>> {
            Ok(Some(1))
        }

        fn release_unused(&self, _f: &File, _o: crate::key::ObjKey) {}
    }
    let mut fx = Fixture::new();
    fx.apt_entry("tool", "1.0", ARCHIVE);
    fx.file("var/cache/apt/archives/tool_1.0_amd64.deb", ARCHIVE);
    let file = fx.open("var/cache/apt/archives/tool_1.0_amd64.deb");
    let path = Path::new("/var/cache/apt/archives/tool_1.0_amd64.deb");
    let obj = fx.table.obj_key(&file).unwrap();
    let moved = Moving(parking_lot::Mutex::new(vec![Ok(Some(7)), Ok(Some(8))]));
    assert_eq!(
        verify_archive(&fx.store, &fx.table, &apt(&fx), &moved, &file, path, false).unwrap(),
        Err(ArchiveRefusal::IdentityChanged)
    );
    assert!(fx.store.pkgfile(obj).unwrap().is_none());
    let full = Moving(parking_lot::Mutex::new(vec![Err(std::io::Error::other("table full"))]));
    assert_eq!(
        verify_archive(&fx.store, &fx.table, &apt(&fx), &full, &file, path, false).unwrap(),
        Err(ArchiveRefusal::WriterOpen)
    );
    let failed_reread = Moving(parking_lot::Mutex::new(vec![
        Ok(Some(7)),
        Err(std::io::Error::other("table full")),
    ]));
    assert!(
        verify_archive(&fx.store, &fx.table, &apt(&fx), &failed_reread, &file, path, false)
            .unwrap()
            .is_err()
    );
    assert!(fx.store.pkgfile(obj).unwrap().is_none());
    let steady = Moving(parking_lot::Mutex::new(vec![Ok(Some(7)), Ok(Some(7))]));
    assert!(
        verify_archive(&fx.store, &fx.table, &apt(&fx), &steady, &file, path, false)
            .unwrap()
            .is_ok()
    );
    assert!(fx.store.pkgfile(obj).unwrap().is_some());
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
    verify_archive(&fx.store, &fx.table, &apt(&fx), &NoWriteGen, &file, path, false)
        .unwrap()
        .unwrap();
    let archive = fx.table.identity(&file).unwrap();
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

/// Audit M6: a governed manager that reinstalls the same version loses the
/// package trust, although the version is known and no `gov_written` entry
/// exists for the files.
#[test]
fn governed_reinstall_of_same_version_is_untrusted() {
    let mut fx = Fixture::new();
    fx.apt_entry("tool", "1.0", ARCHIVE);
    fx.dpkg("tool", "1.0", &[("usr/bin/tool", BIN)], None);
    let pkgs = dpkg_packages(&fx.root, &apt(&fx));
    assert_eq!(baseline_index(&fx, &pkgs).verified, 1);
    assert_eq!(class(&fx, "usr/bin/tool"), TrustClass::PackageVerified);
    // The governed dpkg rewrites the record and the file with the same bytes.
    std::thread::sleep(std::time::Duration::from_millis(20));
    let sums = fx.root.join("var/lib/dpkg/info/tool.md5sums");
    let text = std::fs::read(&sums).unwrap();
    std::fs::write(&sums, text).unwrap();
    std::fs::write(fx.root.join("usr/bin/tool"), BIN).unwrap();
    let links = ArchiveLinks::default();
    let change = IndexMode::Change {
        writer: DbWriter::Governed { tree_id: 9 },
        writer_tgid: 1,
        links: &links,
    };
    let pkgs = dpkg_packages(&fx.root, &apt(&fx));
    assert_eq!(
        index_packages(&fx.store, &fx.table, &fx.sets, &pkgs, &opts(&fx), &change)
            .unwrap()
            .verified,
        0
    );
    let obj = fx.table.obj_key(&fx.open("usr/bin/tool")).unwrap();
    assert!(fx.store.gov_written(obj).unwrap().is_none());
    assert_eq!(class(&fx, "usr/bin/tool"), TrustClass::Untrusted);
    assert!(!fx.store.pkg(obj).unwrap().unwrap().signed_origin);
}

/// Audit M5: a record file that cannot be opened or keyed counts as
/// governed-written: no signed origin.
#[test]
fn unreadable_record_file_gives_no_signed_origin() {
    let mut fx = Fixture::new();
    fx.apt_entry("tool", "1.0", ARCHIVE);
    fx.dpkg("tool", "1.0", &[("usr/bin/tool", BIN)], None);
    let mut pkgs = dpkg_packages(&fx.root, &apt(&fx));
    pkgs[0].record_file = Some(fx.root.join("var/lib/dpkg/info/missing.md5sums"));
    assert_eq!(baseline_index(&fx, &pkgs).verified, 0);
    assert_eq!(class(&fx, "usr/bin/tool"), TrustClass::Untrusted);
}

/// Audit S2: package file lists never reach outside the root through `..`.
#[test]
fn package_paths_with_parent_components_are_skipped() {
    let mut fx = Fixture::new();
    fx.apt_entry("tool", "1.0", ARCHIVE);
    fx.dpkg("tool", "1.0", &[("usr/bin/tool", BIN)], None);
    let mut pkgs = dpkg_packages(&fx.root, &apt(&fx));
    pkgs[0].files = vec![(PathBuf::from("/usr/../usr/bin/tool"), None)];
    assert_eq!(baseline_index(&fx, &pkgs).files, 0);
}

/// Audit S2: a FIFO in a package's file list is neither opened blocking
/// nor indexed.
#[cfg(target_os = "linux")]
#[test]
fn fifo_in_package_list_does_not_block() {
    let mut fx = Fixture::new();
    fx.apt_entry("tool", "1.0", ARCHIVE);
    fx.dpkg("tool", "1.0", &[("usr/bin/tool", BIN)], None);
    std::fs::remove_file(fx.root.join("usr/bin/tool")).unwrap();
    rustix::fs::mkfifoat(rustix::fs::CWD, fx.root.join("usr/bin/tool"), rustix::fs::Mode::RUSR).unwrap();
    let pkgs = dpkg_packages(&fx.root, &apt(&fx));
    assert_eq!(baseline_index(&fx, &pkgs).files, 0);
}

/// Audit S5: a `pkgfile` record holds only while the archive keeps the
/// verified identity.
#[test]
fn pkgfile_record_requires_the_verified_identity() {
    let mut fx = Fixture::new();
    fx.apt_entry("tool", "1.0", ARCHIVE);
    fx.file("var/cache/apt/archives/tool.deb", ARCHIVE);
    let file = fx.open("var/cache/apt/archives/tool.deb");
    let path = Path::new("/var/cache/apt/archives/tool.deb");
    verify_archive(&fx.store, &fx.table, &apt(&fx), &NoWriteGen, &file, path, false)
        .unwrap()
        .unwrap();
    let verified = fx.table.identity(&file).unwrap();
    assert!(fx.store.pkgfile_for(verified).unwrap().is_some());
    // Rewritten without the indexer seeing the write: same object, new
    // identity, no record.
    std::thread::sleep(std::time::Duration::from_millis(20));
    std::fs::write(fx.root.join("var/cache/apt/archives/tool.deb"), b"tampered archive!").unwrap();
    let changed = fx.table.identity(&fx.open("var/cache/apt/archives/tool.deb")).unwrap();
    assert_eq!(changed.obj, verified.obj);
    assert!(fx.store.pkgfile_for(changed).unwrap().is_none());
}

/// Revision 6.1 (3.5, B0-L1 audit M7): a list file last written by a
/// governed process never verifies a package.
#[test]
fn governed_write_to_apt_lists_never_verifies_package() {
    let mut fx = Fixture::new();
    fx.apt_entry("tool", "1.0", ARCHIVE);
    fx.dpkg("tool", "1.0", &[("usr/bin/tool", BIN)], None);
    let index = load_apt_index(&fx.root, &|p| p.to_string_lossy().ends_with("_Packages"));
    assert!(index.packages.is_empty());
    let pkgs = dpkg_packages(&fx.root, &index);
    assert!(!pkgs[0].signed_origin);
    assert_eq!(baseline_index(&fx, &pkgs).verified, 0);
    assert_eq!(class(&fx, "usr/bin/tool"), TrustClass::Untrusted);
    // The covering InRelease is recorded as what verified the package.
    let index = apt(&fx);
    let key = ("tool".to_owned(), "1.0".to_owned(), "amd64".to_owned());
    assert_eq!(
        index.packages.get(&key).map(|(_, r)| r.as_str()),
        Some("deb.example.org_debian_dists_stable_InRelease")
    );
}

/// Revision 6.1 (1.1, audit S4): `[trusted=yes]` and `Trusted: yes`
/// sources give no signed origin.
#[test]
fn trusted_yes_source_gives_no_signed_origin() {
    let mut fx = Fixture::new();
    fx.apt_entry("tool", "1.0", ARCHIVE);
    assert!(!apt(&fx).packages.is_empty());
    fx.file(
        "etc/apt/sources.list",
        b"deb [arch=amd64 trusted=yes] http://deb.example.org/debian stable main\n",
    );
    assert!(apt(&fx).packages.is_empty());
    std::fs::remove_file(fx.root.join("etc/apt/sources.list")).unwrap();
    fx.file(
        "etc/apt/sources.list.d/example.sources",
        b"Types: deb\nURIs: http://deb.example.org/debian\nSuites: stable\nComponents: main\nTrusted: yes\n",
    );
    assert!(apt(&fx).packages.is_empty());
}

/// Revision 6.1 (1.1, audit S4): apt configured to accept unsigned
/// repositories gives no signed origin.
#[test]
fn allow_insecure_repositories_gives_no_signed_origin() {
    for setting in [
        "Acquire::AllowInsecureRepositories \"true\";\n",
        "Acquire { AllowDowngradeToInsecureRepositories \"1\"; };\n",
        "APT::Get::AllowUnauthenticated \"yes\";\n",
    ] {
        let mut fx = Fixture::new();
        fx.apt_entry("tool", "1.0", ARCHIVE);
        assert!(!apt(&fx).packages.is_empty());
        fx.file("etc/apt/apt.conf.d/99local", setting.as_bytes());
        assert!(apt(&fx).packages.is_empty(), "{setting}");
    }
    // An explicit "false" does not disable signed origin.
    let mut fx = Fixture::new();
    fx.apt_entry("tool", "1.0", ARCHIVE);
    fx.file(
        "etc/apt/apt.conf.d/99local",
        b"Acquire::AllowInsecureRepositories \"false\";\n",
    );
    assert!(!apt(&fx).packages.is_empty());
}

/// Revision 6.1 (1.1, audit S4): a `Release` counts only with its
/// `Release.gpg`.
#[test]
fn release_without_gpg_gives_no_signed_origin() {
    let mut fx = Fixture::new();
    fx.apt_entry("tool", "1.0", ARCHIVE);
    let lists = fx.root.join("var/lib/apt/lists");
    let inrelease = lists.join("deb.example.org_debian_dists_stable_InRelease");
    let text = std::fs::read_to_string(&inrelease).unwrap();
    std::fs::remove_file(&inrelease).unwrap();
    let body = clearsigned_body(&text).unwrap();
    std::fs::write(lists.join("deb.example.org_debian_dists_stable_Release"), &body).unwrap();
    assert!(apt(&fx).packages.is_empty());
    std::fs::write(lists.join("deb.example.org_debian_dists_stable_Release.gpg"), b"sig").unwrap();
    assert!(!apt(&fx).packages.is_empty());
    // A governed-written Release.gpg does not count either.
    let index = load_apt_index(&fx.root, &|p| p.extension().is_some_and(|e| e == "gpg"));
    assert!(index.packages.is_empty());
}

/// B0-L1 audit R2-S3: list names follow apt's `URItoFileName`, so a
/// `[trusted=yes]` source with a `file:/` or `copy:/` URI (no `//`) is
/// skipped as well.
#[test]
fn trusted_yes_local_uri_gives_no_signed_origin() {
    assert_eq!(
        uri_to_file_name("http://deb.example.org/debian/"),
        "deb.example.org_debian"
    );
    assert_eq!(uri_to_file_name("https://user:pw@host:8080/a_b"), "host:8080_a%5fb");
    for uri in [
        "file:/srv/repo",
        "copy:/srv/repo",
        "file:///srv/repo",
        "copy:///srv/repo/",
    ] {
        assert_eq!(uri_to_file_name(uri), "_srv_repo", "{uri}");
    }
    for (uri, line) in [
        ("copy:/srv/repo", "deb [trusted=yes] copy:/srv/repo stable main\n"),
        ("file:/srv/repo", "deb [trusted=yes] file:/srv/repo stable main\n"),
    ] {
        let mut fx = Fixture::new();
        fx.apt_entry("tool", "1.0", ARCHIVE);
        let lists = fx.root.join("var/lib/apt/lists");
        for name in [
            "deb.example.org_debian_dists_stable_InRelease",
            "deb.example.org_debian_dists_stable_main_binary-amd64_Packages",
        ] {
            let local = name.replace("deb.example.org_debian", "_srv_repo");
            std::fs::rename(lists.join(name), lists.join(local)).unwrap();
        }
        assert!(!apt(&fx).packages.is_empty(), "{uri}");
        fx.file("etc/apt/sources.list", line.as_bytes());
        assert!(apt(&fx).packages.is_empty(), "{uri}");
    }
}

/// B0-L1 audit R4-S4: one package batch is de-duplicated by object key. An
/// object named by two entries (hard links) is released once when neither
/// is verified, and not at all when one of them kept a trusted insert, so
/// an unverified entry never gives back the reservation of a trusted one.
#[test]
fn package_batch_releases_each_object_once() {
    use std::sync::atomic::{AtomicU64, Ordering};
    #[derive(Debug, Default)]
    struct Counting(AtomicU64);
    impl WriteGenSource for Counting {
        fn generation(&self, _f: &File, _o: crate::key::ObjKey) -> std::io::Result<Option<u64>> {
            Ok(Some(1))
        }

        fn lookup_generation(&self, _f: &File, _o: crate::key::ObjKey) -> std::io::Result<Option<u64>> {
            Ok(Some(1))
        }

        fn release_unused(&self, _f: &File, _o: crate::key::ObjKey) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    let released = |good: &[u8], linked: &[u8]| {
        let mut fx = Fixture::new();
        fx.apt_entry("tool", "1.0", ARCHIVE);
        fx.dpkg("tool", "1.0", &[("usr/bin/tool", BIN)], None);
        let link = fx.root.join("usr/bin/tool2");
        std::fs::hard_link(fx.root.join("usr/bin/tool"), &link).unwrap();
        let sums = format!(
            "{}  usr/bin/tool\n{}  usr/bin/tool2\n",
            crate::testutil::md5_hex(good),
            crate::testutil::md5_hex(linked)
        );
        std::fs::write(fx.root.join("var/lib/dpkg/info/tool.md5sums"), sums).unwrap();
        let pkgs = dpkg_packages(&fx.root, &apt(&fx));
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].files.len(), 2);
        let source = std::sync::Arc::new(Counting::default());
        let opts = IndexOptions {
            write_gen: source.clone(),
            ..opts(&fx)
        };
        index_packages(&fx.store, &fx.table, &fx.sets, &pkgs, &opts, &IndexMode::Baseline).unwrap();
        source.0.load(Ordering::SeqCst)
    };
    // Neither entry verified: one release for the one object.
    assert_eq!(released(b"wrong", b"also wrong"), 1);
    // The first entry kept its trusted insert: the second does not release.
    assert_eq!(released(BIN, b"wrong"), 0);
}

#[test]
fn md5_from_hex_accepts_lower_and_upper_case() {
    let lower = md5_from_hex("00112233445566778899aabbccddeeff").unwrap();
    let upper = md5_from_hex("00112233445566778899AABBCCDDEEFF").unwrap();
    assert_eq!(lower, upper);
    assert_eq!(lower[0], 0x00);
    assert_eq!(lower[1], 0x11);
    assert_eq!(lower[15], 0xff);
}

#[test]
fn md5_from_hex_rejects_wrong_length() {
    assert!(md5_from_hex("").is_none());
    assert!(md5_from_hex(&"a".repeat(31)).is_none());
    assert!(md5_from_hex(&"a".repeat(33)).is_none());
}

#[test]
fn md5_from_hex_rejects_non_hex_character() {
    assert!(md5_from_hex(&format!("{}g", "a".repeat(31))).is_none());
    assert!(md5_from_hex(&format!("{} ", "a".repeat(31))).is_none());
}

#[test]
fn md5_from_hex_rejects_sign_in_pair() {
    assert!(md5_from_hex(&"+f".repeat(16)).is_none());
    assert!(md5_from_hex(&"f+".repeat(16)).is_none());
    assert!(md5_from_hex(&"-f".repeat(16)).is_none());
}

/// A PEP 552 header: magic, flags, then the source's mtime and size (low 32 bits).
fn pyc_header(flags: u32, mtime: u32, size: u32) -> Vec<u8> {
    let mut v = b"\xcb\x0d\x0d\x0a".to_vec();
    v.extend_from_slice(&flags.to_le_bytes());
    v.extend_from_slice(&mtime.to_le_bytes());
    v.extend_from_slice(&size.to_le_bytes());
    v.extend_from_slice(b"\xe3 code object body");
    v
}

#[test]
fn bytecode_of_a_verified_source_is_trusted_when_its_header_matches() {
    use std::os::unix::fs::MetadataExt as _;
    const PY: &[u8] = b"def f():\n    return 1\n";
    let mut fx = Fixture::new();
    fx.apt_entry("pylib", "1.0", ARCHIVE);
    fx.dpkg("pylib", "1.0", &[("usr/lib/python3/dist-packages/m.py", PY)], None);
    let meta = std::fs::metadata(fx.root.join("usr/lib/python3/dist-packages/m.py")).unwrap();
    let (mtime, size) = (
        u32::try_from(meta.mtime()).unwrap(),
        u32::try_from(meta.size()).unwrap(),
    );
    let cache = "usr/lib/python3/dist-packages/__pycache__";
    fx.file(&format!("{cache}/m.cpython-312.pyc"), &pyc_header(0, mtime, size));
    fx.file(&format!("{cache}/m.cpython-312.opt-1.pyc"), &pyc_header(0, mtime, size));
    fx.file(
        &format!("{cache}/m.cpython-311.pyc"),
        &pyc_header(0, mtime.wrapping_add(1), size),
    );
    fx.file(&format!("{cache}/m.cpython-313.pyc"), &pyc_header(1, mtime, size));
    fx.file(&format!("{cache}/mm.cpython-312.pyc"), &pyc_header(0, mtime, size));
    fx.file(&format!("{cache}/m.cpython-310.pyc"), &pyc_header(0, mtime, size));
    crate::testutil::set_mode(&fx.root.join(format!("{cache}/m.cpython-310.pyc")), 0o666);
    let counts = baseline_index(&fx, &dpkg_packages(&fx.root, &apt(&fx)));
    assert_eq!((counts.verified, counts.bytecode), (1, 2));
    assert_eq!(
        class(&fx, &format!("{cache}/m.cpython-312.pyc")),
        TrustClass::PackageVerified
    );
    assert_eq!(
        class(&fx, &format!("{cache}/m.cpython-312.opt-1.pyc")),
        TrustClass::PackageVerified
    );
    let id = fx
        .table
        .identity(&fx.open(&format!("{cache}/m.cpython-312.pyc")))
        .unwrap();
    assert_eq!(
        fx.store.provenance(&id).unwrap().unwrap().reason,
        TrustReason::PackageBytecode
    );
    // Stale, hash-based, another module's and writable files are not.
    for rel in [
        "m.cpython-311.pyc",
        "m.cpython-313.pyc",
        "mm.cpython-312.pyc",
        "m.cpython-310.pyc",
    ] {
        assert_eq!(class(&fx, &format!("{cache}/{rel}")), TrustClass::Untrusted, "{rel}");
    }
}

#[test]
fn bytecode_written_by_a_governed_process_is_not_trusted() {
    use std::os::unix::fs::MetadataExt as _;
    const PY: &[u8] = b"x = 1\n";
    let mut fx = Fixture::new();
    fx.apt_entry("pylib", "1.0", ARCHIVE);
    fx.dpkg("pylib", "1.0", &[("usr/lib/python3/dist-packages/g.py", PY)], None);
    let meta = std::fs::metadata(fx.root.join("usr/lib/python3/dist-packages/g.py")).unwrap();
    let (mtime, size) = (
        u32::try_from(meta.mtime()).unwrap(),
        u32::try_from(meta.size()).unwrap(),
    );
    let rel = "usr/lib/python3/dist-packages/__pycache__/g.cpython-312.pyc";
    fx.file(rel, &pyc_header(0, mtime, size));
    let obj = fx.table.identity(&fx.open(rel)).unwrap().obj;
    fx.store
        .record_gov_written(obj, GovWritten { tree_id: 9, at_ms: 1 })
        .unwrap();
    let counts = baseline_index(&fx, &dpkg_packages(&fx.root, &apt(&fx)));
    assert_eq!(counts.bytecode, 0);
    assert_eq!(class(&fx, rel), TrustClass::Untrusted);
}

/// A whole installed package is found by name with its files: from
/// `md5sums`, or from the `.list` file list when a package ships no sums.
#[test]
fn package_files_by_name() {
    let mut fx = Fixture::new();
    fx.dpkg(
        "chromey",
        "1.2-1",
        &[("opt/chromey/chromey", BIN), ("opt/chromey/wrap", b"#!/bin/sh\n")],
        None,
    );
    let (m, v, files) = package_files(&fx.root, "chromey").unwrap();
    assert_eq!((m, v.as_str()), (PkgManager::Dpkg, "1.2-1"));
    let paths: Vec<&PathBuf> = files.iter().map(|(p, _)| p).collect();
    assert_eq!(
        paths,
        [
            &PathBuf::from("/opt/chromey/chromey"),
            &PathBuf::from("/opt/chromey/wrap")
        ]
    );
    assert!(files.iter().all(|(_, d)| matches!(d, Some(FileDigest::Md5(_)))));
    assert!(package_files(&fx.root, "absent").is_none());
    // No md5sums: the .list names every path (directories too).
    let status = fx.root.join("var/lib/dpkg/status");
    let mut text = std::fs::read_to_string(&status).unwrap();
    text.push_str("Package: zoomy\nStatus: install ok installed\nArchitecture: amd64\nVersion: 6.0\n\n");
    std::fs::write(&status, text).unwrap();
    std::fs::write(
        fx.root.join("var/lib/dpkg/info/zoomy.list"),
        "/.\n/opt\n/opt/zoomy\n/opt/zoomy/zoomy\n",
    )
    .unwrap();
    let (_, v, files) = package_files(&fx.root, "zoomy").unwrap();
    assert_eq!(v, "6.0");
    assert_eq!(files.last(), Some(&(PathBuf::from("/opt/zoomy/zoomy"), None)));
}

/// `rpm -q --dump`: the path may hold spaces; the digest is SHA-256 or MD5.
#[test]
fn rpm_dump_lines() {
    let sha = "ab".repeat(32);
    let md5 = "cd".repeat(16);
    let zero = "0".repeat(64);
    let text = format!(
        "/opt/app/app 120 1700000000 {sha} 0100755 root root 0 0 0 X\n\
         /opt/app/my file 5 1700000000 {md5} 0100644 root root 0 0 0 X\n\
         /opt/app 4096 1700000000 {zero} 040755 root root 0 0 0 X\n\
         garbage line\n"
    );
    let files = rpm_dump_files(&text);
    assert_eq!(files.len(), 3);
    assert!(matches!(files.first(), Some((p, Some(FileDigest::Sha256(_)))) if p == Path::new("/opt/app/app")));
    assert!(matches!(files.get(1), Some((p, Some(FileDigest::Md5(_)))) if p == Path::new("/opt/app/my file")));
}
