// Clippy does not treat the `cfg(all(test, unix))` gate as a test context.
#![allow(clippy::unwrap_used)]

use super::*;
use crate::index::{ActiveAllowlist, TrustIndex};
use crate::provenance::TrustClass;
use crate::testutil::{Fixture, set_mode};
use crate::writegen::NoWriteGen;

fn learn_at(fx: &Fixture, root: &str, rel: &str) -> Option<(IdentityKey, u16)> {
    match learn_scanned(fx, root, rel, ScanOutcome::Clean) {
        Learn::Learned(id, bits) => Some((id, bits)),
        Learn::Detected | Learn::No => None,
    }
}

fn learn_scanned(fx: &Fixture, root: &str, rel: &str, outcome: ScanOutcome) -> Learn {
    let home = fx.root.join("home/alice");
    let root = fx.root.join(root);
    let folder = Folder {
        home: &home,
        root: &root,
        owner: fx.uid(),
        updater: None,
    };
    let path = fx.root.join(rel);
    let file = File::open(&path).unwrap();
    let scan = move |_: &File, _: &Path| outcome;
    learn(
        &fx.store,
        &fx.table,
        &fx.sets,
        &NoWriteGen,
        &file,
        &path,
        &folder,
        &scan,
    )
    .unwrap()
}

fn class(fx: &Fixture, rel: &str) -> TrustClass {
    let idx = TrustIndex::new(&fx.store, ActiveAllowlist::default());
    let id = fx.table.identity(&fx.open(rel)).unwrap();
    idx.classify(&id, 1000).unwrap().class
}

fn tree(fx: &Fixture) {
    for d in ["home", "home/alice"] {
        std::fs::create_dir_all(fx.root.join(d)).unwrap();
        set_mode(&fx.root.join(d), 0o755);
    }
}

#[test]
fn application_folders_of_home_executables() {
    let home = Path::new("/home/a");
    let root = |exe: &str| app_root(Path::new(exe), home);
    assert_eq!(root("/home/a/firefox/firefox"), Some(PathBuf::from("/home/a/firefox")));
    assert_eq!(
        root("/home/a/.local/share/JetBrains/Toolbox/bin/jetbrains-toolbox"),
        Some(PathBuf::from("/home/a/.local/share/JetBrains/Toolbox"))
    );
    assert_eq!(root("/home/a/.cargo/bin/rustup"), Some(PathBuf::from("/home/a/.cargo")));
    for shared in [
        "/home/a/.local/bin/tool",
        "/home/a/bin/tool",
        "/home/a/tool",
        "/home/a/Downloads/tool",
        "/home/a/.local/share/tool",
        "/usr/bin/tool",
        "/home/b/app/tool",
    ] {
        assert_eq!(root(shared), None, "{shared}");
    }
}

#[test]
fn interpreters_and_downloaders_never_update_a_folder() {
    assert!(writer_eligible(0));
    assert!(writer_eligible(bits::CREDPROC));
    for b in [
        bits::INTERP,
        bits::SHELL,
        bits::BROWSER,
        bits::TOOLCHAIN,
        bits::NETFETCH,
        bits::PKGMGR,
    ] {
        assert!(!writer_eligible(b), "{b:#x}");
    }
}

#[test]
fn an_update_inside_the_folder_is_learned() {
    let fx = Fixture::new();
    tree(&fx);
    fx.file("home/alice/firefox/firefox", b"\x7fELF old");
    let lib = "home/alice/firefox/updated/libxul.so";
    fx.file(lib, b"\x7fELF new library");
    set_mode(&fx.root.join(lib), 0o644);
    let (_, id_bits) = learn_at(&fx, "home/alice/firefox", lib).unwrap();
    assert_eq!(class(&fx, lib), TrustClass::Learned);
    let p = fx
        .store
        .provenance(&fx.table.identity(&fx.open(lib)).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(p.reason, crate::provenance::TrustReason::SelfUpdate);
    assert_eq!(p.bits, id_bits);
    // Learned once: a second event for the same identity changes nothing.
    assert_eq!(learn_at(&fx, "home/alice/firefox", lib), None);
    // A chmod changes its change time: learned again, the earlier record gone.
    std::thread::sleep(std::time::Duration::from_millis(20));
    set_mode(&fx.root.join(lib), 0o755);
    assert!(learn_at(&fx, "home/alice/firefox", lib).is_some());
    let id = fx.table.identity(&fx.open(lib)).unwrap();
    let records = fx.store.provenance_of_object(id.obj).unwrap();
    assert_eq!(records.len(), 1, "{records:?}");
    assert_eq!(records.first().map(|r| r.0), Some(id));
}

#[test]
fn an_update_the_scanner_flags_or_cannot_finish_is_not_learned() {
    let fx = Fixture::new();
    tree(&fx);
    fx.file("home/alice/firefox/firefox", b"\x7fELF old");
    let lib = "home/alice/firefox/libbad.so";
    fx.file(lib, b"\x7fELF flagged");
    set_mode(&fx.root.join(lib), 0o644);
    assert_eq!(
        learn_scanned(&fx, "home/alice/firefox", lib, ScanOutcome::Detected),
        Learn::Detected
    );
    assert_eq!(
        learn_scanned(&fx, "home/alice/firefox", lib, ScanOutcome::Incomplete),
        Learn::No
    );
    assert_eq!(class(&fx, lib), TrustClass::Untrusted);
}

#[test]
fn outside_the_folder_or_not_code_is_not_learned() {
    let fx = Fixture::new();
    tree(&fx);
    fx.file("home/alice/firefox/firefox", b"\x7fELF old");
    let out = "home/alice/Downloads/payload";
    fx.file(out, b"\x7fELF payload");
    assert_eq!(learn_at(&fx, "home/alice/firefox", out), None);
    let data = "home/alice/firefox/updates/0/update.status";
    fx.file(data, b"applied");
    set_mode(&fx.root.join(data), 0o644);
    assert_eq!(learn_at(&fx, "home/alice/firefox", data), None);
}

#[test]
fn writable_by_others_or_linked_is_not_learned() {
    let fx = Fixture::new();
    tree(&fx);
    let open = "home/alice/app/lib/open.so";
    fx.file(open, b"\x7fELF");
    set_mode(&fx.root.join("home/alice/app/lib"), 0o777);
    assert_eq!(learn_at(&fx, "home/alice/app", open), None);
    let wide = "home/alice/app2/wide.so";
    fx.file(wide, b"\x7fELF");
    set_mode(&fx.root.join(wide), 0o666);
    assert_eq!(learn_at(&fx, "home/alice/app2", wide), None);
    let linked = "home/alice/app3/linked.so";
    fx.file(linked, b"\x7fELF");
    std::fs::hard_link(fx.root.join(linked), fx.root.join("home/alice/other.so")).unwrap();
    assert_eq!(learn_at(&fx, "home/alice/app3", linked), None);
}

#[test]
fn written_by_a_governed_process_is_not_learned() {
    let fx = Fixture::new();
    tree(&fx);
    let lib = "home/alice/app/lib.so";
    fx.file(lib, b"\x7fELF");
    let id = fx.table.identity(&fx.open(lib)).unwrap();
    fx.store
        .record_gov_written(id.obj, crate::records::GovWritten { tree_id: 7, at_ms: 1 })
        .unwrap();
    assert_eq!(learn_at(&fx, "home/alice/app", lib), None);
}
