#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use super::*;
use crate::objsets::ObjectSets;
use crate::pattern::Homes;

fn touch(root: &Path, rel: &str) -> PathBuf {
    let p = root.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(&p, b"x").unwrap();
    p
}

fn mkdir(root: &Path, rel: &str) -> PathBuf {
    let p = root.join(rel);
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// A small host: one login user, a few set objects, missing set directories.
fn host() -> (tempfile::TempDir, KernelPlan) {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    touch(r, "home/alice/.ssh/id_ed25519");
    touch(r, "home/alice/.ssh/id_ed25519.pub");
    touch(r, "home/alice/.bashrc");
    mkdir(r, "home/alice/.config");
    touch(r, "etc/cron.d/job");
    touch(r, "etc/shadow");
    touch(r, "etc/fstab");
    touch(r, "var/lib/dpkg/status");
    mkdir(r, "usr/lib/modules/6.1.0");
    let sets = ObjectSets::compiled(&Homes {
        homes: vec!["/root".to_owned(), "/home/alice".to_owned()],
    });
    let plan = resolve(&sets, r, Limits::default(), &[]);
    (t, plan)
}

#[test]
fn fnv_and_mix_match_the_kernel_constants() {
    assert_eq!(fnv(SEED_EXACT, b"a"), 0xaf63_dc4c_8601_ec8c);
    assert_eq!(mix64(0), 0);
}

#[test]
fn name_keys_of_globs() {
    assert!(matches!(NameKey::of("id_*"), NameKey::Prefix { len: 3, .. }));
    assert!(matches!(NameKey::of("*.pub"), NameKey::Suffix { len: 4, .. }));
    assert_eq!(NameKey::of("*"), NameKey::Wild);
    assert!(NameKey::of("id_*").matches("id_rsa"));
    assert!(NameKey::of("*.pub").matches("id_rsa.pub"));
}

#[test]
fn existing_members_and_exclusions() {
    let (t, plan) = host();
    let r = t.path();
    assert!(plan.members[&r.join("home/alice/.ssh/id_ed25519")] & SetMask::CREDENTIAL_STORES != 0);
    assert!(!plan.members.contains_key(&r.join("home/alice/.ssh/id_ed25519.pub")));
    assert!(plan.members[&r.join("etc/fstab")] & SetMask::PERSISTENCE != 0);
}

/// `a1_new_key_in_ssh_dir_protected`.
#[test]
fn new_key_in_ssh_dir_is_a_member_by_name() {
    let (t, plan) = host();
    let r = t.path();
    assert!(name_bits(&plan, &r.join("home/alice/.ssh/id_new")) & SetMask::CREDENTIAL_STORES != 0);
    assert_eq!(
        name_bits(&plan, &r.join("home/alice/.ssh/id_new.pub")) & SetMask::CREDENTIAL_STORES,
        0
    );
}

/// `a3_create_in_missing_autostart_dir_refused_t1`.
#[test]
fn missing_set_directory_is_covered_by_names() {
    let (t, plan) = host();
    let r = t.path();
    let autostart = r.join("home/alice/.config/autostart");
    assert!(name_bits(&plan, &autostart) & SetMask::PERSISTENCE != 0);
    assert!(name_bits(&plan, &autostart.join("evil.desktop")) & SetMask::PERSISTENCE != 0);
    assert_eq!(
        name_bits(&plan, &r.join("home/alice/.toolrc")) & SetMask::PERSISTENCE,
        0
    );
}

#[test]
fn subtree_directories_and_ancestors() {
    let (t, plan) = host();
    let r = t.path();
    assert!(plan.dirs[&r.join("etc/cron.d")].subtree & SetMask::PERSISTENCE != 0);
    assert!(plan.dirs[&r.join("usr/lib/modules")].subtree & SetMask::KERNEL_CODE != 0);
    assert!(plan.dirs[&r.join("usr/lib")].flags & PD_ANCESTOR != 0);
    assert!(plan.dirs[&r.join("var/lib")].flags & PD_ANCHOR_ANCESTOR != 0);
}

/// F-B0L3-1.
#[test]
fn browser_and_editor_extensions_are_persistence() {
    let sets = ObjectSets::compiled(&Homes {
        homes: vec!["/home/alice".to_owned()],
    });
    for p in [
        "/home/alice/.mozilla/firefox/abc.default/user.js",
        "/home/alice/.mozilla/firefox/abc.default/extensions/x@y.xpi",
        "/home/alice/.config/google-chrome/Default/Extensions/abcd/1.0/manifest.json",
        "/home/alice/.config/chromium/NativeMessagingHosts/com.x.json",
        "/home/alice/.vscode/extensions/pub.ext-1.0/package.json",
    ] {
        assert!(sets.sets_of(Path::new(p)).has(SetMask::PERSISTENCE), "{p}");
    }
}
