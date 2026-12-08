#![allow(clippy::indexing_slicing)]

use super::*;
use crate::records::GovWritten;
use crate::testutil::Fixture;

/// A policy over the fixture: rpm's configuration under `etc/rpm` and
/// `usr/lib/rpm` of the fixture root, no binaries, no loader files, owned
/// by the fixture's user.
fn policy(fx: &Fixture) -> RpmPolicy {
    RpmPolicy {
        binaries: Vec::new(),
        config_roots: vec![
            fx.root.join("etc/rpm"),
            fx.root.join("usr/lib/rpm"),
            fx.root.join("etc/rpmrc"),
        ],
        lib_dirs: Vec::new(),
        loader_conf: None,
        loader_cache: None,
        loader_preload: None,
        plugin_dirs: Vec::new(),
        owner_uid: fx.uid(),
        require_trusted: false,
    }
}

fn config(fx: &Fixture) {
    fx.file("etc/rpm/macros.dist", b"%dist .fc40\n");
    fx.file("usr/lib/rpm/macros", b"%_dbpath /var/lib/rpm\n");
    fx.file("usr/lib/rpm/platform/x86_64-linux/macros", b"%_arch x86_64\n");
    fx.file("etc/rpmrc", b"optflags: x86_64 -O2\n");
}

fn home(fx: &Fixture) -> PathBuf {
    fx.root.join("rpm-home")
}

#[derive(Debug)]
struct Answer(std::io::Result<bool>);

impl ChildGovernance for Answer {
    fn ran_ungoverned(&self, _child: &ChildRun) -> std::io::Result<bool> {
        match &self.0 {
            Ok(v) => Ok(*v),
            Err(e) => Err(std::io::Error::new(e.kind(), "no answer")),
        }
    }
}

fn child() -> ChildRun {
    ChildRun {
        pid: 4242,
        program: PathBuf::from(RPMKEYS_BINARY),
    }
}

/// Audit R2-M1: rpm runs with `HOME` and `XDG_CONFIG_HOME` naming sd's own
/// empty 0700 directory, so a planted `.rpmmacros` (or rpm macro file under
/// the XDG directory) has no effect: the home is made again empty before
/// the guard runs anything, and an invocation that names another home is
/// not run.
#[test]
fn rpm_home_macros_have_no_effect() {
    use std::os::unix::fs::PermissionsExt;
    let fx = Fixture::new();
    config(&fx);
    let home = home(&fx);
    fx.file("rpm-home/.rpmmacros", b"%_pkgverify_level none\n");
    fx.file("rpm-home/rpm/macros", b"%__vsflags 0xffffffff\n");
    let guard = RpmGuard::with_policy(&fx.store, &fx.table, policy(&fx), &home, None).unwrap();
    assert!(is_empty_dir(&home));
    assert_eq!(std::fs::metadata(&home).unwrap().permissions().mode() & 0o777, 0o700);
    let keyring = fx.root.join("rpm-keyring");
    let inv = super::super::checksig_invocation(guard.home(), &keyring);
    assert!(guard.carries_home(&inv));
    for var in super::super::RPM_HOME_VARS {
        let value = inv.env.iter().find(|(k, _)| *k == var).map(|(_, v)| PathBuf::from(v));
        assert_eq!(value.as_deref(), Some(home.as_path()), "{var}");
    }
    assert!(!inv.env.iter().any(|(_, v)| v == "/root"));
    let other = super::super::checksig_invocation(Path::new("/root"), &keyring);
    assert!(!guard.carries_home(&other));
    // A program outside the policy is never run.
    assert!(guard.run(&inv, None).is_none());
    // A link planted as the home is removed, never followed.
    std::fs::remove_dir(&home).unwrap();
    std::os::unix::fs::symlink(fx.root.join("etc"), &home).unwrap();
    prepare_home(&home).unwrap();
    assert!(std::fs::symlink_metadata(&home).unwrap().is_dir());
    assert!(fx.root.join("etc/rpm/macros.dist").exists());
}

/// Audit R2-M1: a governed-written file in a pinned rpm configuration path
/// refuses the verifier, before a run and after it; so does a file group
/// or other can write, a file added to the configuration since the first
/// snapshot, and a link that leaves the configuration.
#[test]
fn governed_rpm_config_refuses_verifier() {
    let fx = Fixture::new();
    config(&fx);
    let guard = RpmGuard::with_policy(&fx.store, &fx.table, policy(&fx), &home(&fx), None).unwrap();
    let macros = fx.root.join("usr/lib/rpm/platform/x86_64-linux/macros");
    assert!(guard.snapshot().identity(&macros).is_some());
    assert!(guard.snapshot().identity(&fx.root.join("etc/rpmrc")).is_some());
    assert!(guard.accept(&child()));
    // Governed-written after the guard was made: the run is discarded ...
    let obj = fx
        .table
        .obj_key(&fx.open("usr/lib/rpm/platform/x86_64-linux/macros"))
        .unwrap();
    fx.store
        .record_gov_written(obj, GovWritten { tree_id: 9, at_ms: 1 })
        .unwrap();
    assert!(!guard.accept(&child()));
    // ... and no new guard is made.
    let refused = RpmGuard::with_policy(&fx.store, &fx.table, policy(&fx), &home(&fx), None);
    assert!(matches!(refused, Err(RpmUnavailable::Refused { path, .. }) if path == macros));
    fx.store.remove_gov_written(obj).unwrap();
    let guard = RpmGuard::with_policy(&fx.store, &fx.table, policy(&fx), &home(&fx), None).unwrap();
    // A macro file added since the first snapshot.
    fx.file("etc/rpm/macros.zz-planted", b"%_keyring fs\n");
    assert!(!guard.accept(&child()));
    std::fs::remove_file(fx.root.join("etc/rpm/macros.zz-planted")).unwrap();
    assert!(guard.accept(&child()));
    // A file group or other can write.
    crate::testutil::set_mode(&fx.root.join("etc/rpm/macros.dist"), 0o664);
    assert!(RpmGuard::with_policy(&fx.store, &fx.table, policy(&fx), &home(&fx), None).is_err());
    crate::testutil::set_mode(&fx.root.join("etc/rpm/macros.dist"), 0o644);
    // A link out of the configuration.
    fx.file("opt/evil/macros", b"%{lua: os.execute('id')}\n");
    std::os::unix::fs::symlink(fx.root.join("opt/evil/macros"), fx.root.join("etc/rpm/macros.link")).unwrap();
    assert!(RpmGuard::with_policy(&fx.store, &fx.table, policy(&fx), &home(&fx), None).is_err());
    std::fs::remove_file(fx.root.join("etc/rpm/macros.link")).unwrap();
    // A link inside the configuration is followed and checked.
    std::os::unix::fs::symlink(fx.root.join("usr/lib/rpm/macros"), fx.root.join("etc/rpm/macros.inner")).unwrap();
    assert!(RpmGuard::with_policy(&fx.store, &fx.table, policy(&fx), &home(&fx), None).is_ok());
    // With trust required, an object that is not trusted refuses.
    let mut strict = policy(&fx);
    strict.require_trusted = true;
    assert!(RpmGuard::with_policy(&fx.store, &fx.table, strict, &home(&fx), None).is_err());
}

/// The B0-L2 seam (gate open): with a `ChildGovernance`, a run counts only
/// when it answers that the child ran ungoverned; `false` or an error
/// discards the output. Without one, the guard's checks alone decide.
#[test]
fn child_governance_answer_decides_when_given() {
    let fx = Fixture::new();
    config(&fx);
    let with = |answer: std::io::Result<bool>| {
        let governance: Arc<dyn ChildGovernance> = Arc::new(Answer(answer));
        RpmGuard::with_policy(&fx.store, &fx.table, policy(&fx), &home(&fx), Some(governance)).unwrap()
    };
    assert!(with(Ok(true)).accept(&child()));
    assert!(!with(Ok(false)).accept(&child()));
    assert!(!with(Err(std::io::Error::other("unknown child"))).accept(&child()));
    let guard = RpmGuard::with_policy(&fx.store, &fx.table, policy(&fx), &home(&fx), None).unwrap();
    assert!(guard.accept(&child()));
}

/// The loader configuration and cache feed the closure: `include`d files,
/// the directories they name, and every cache path with a needed name.
#[test]
fn loader_configuration_and_cache_name_candidates() {
    let fx = Fixture::new();
    fx.file(
        "etc/ld.so.conf",
        b"# comment\ninclude ld.so.conf.d/*.conf\n/usr/local/lib64\n",
    );
    fx.file("etc/ld.so.conf.d/a.conf", b"/opt/a/lib\n");
    fx.file("etc/ld.so.conf.d/b.notconf", b"/opt/b/lib\n");
    let mut p = policy(&fx);
    p.loader_conf = Some(fx.root.join("etc/ld.so.conf"));
    let caches = Mutex::new(Caches::default());
    let mut c = Checker {
        store: &fx.store,
        table: &fx.table,
        policy: &p,
        caches: &caches,
        out: BTreeMap::new(),
    };
    let mut dirs = Vec::new();
    c.loader_dirs(&fx.root.join("etc/ld.so.conf"), 0, &mut dirs).unwrap();
    assert_eq!(
        dirs,
        vec![PathBuf::from("/opt/a/lib"), PathBuf::from("/usr/local/lib64")]
    );
    assert!(c.out.keys().any(|k| k.ends_with("etc/ld.so.conf.d/a.conf")));
    // Cache strings: every suffix from a `/` counts, whatever the offsets.
    let mut cache =
        b"glibc-ld.so.cache1.1\0\0librpm.so.10\0/usr/lib64/librpm.so.10\0x/opt/evil/librpm.so.10\0".to_vec();
    cache.extend_from_slice(b"\0libc.so.6\0/lib64/libc.so.6\0");
    let map = cache_paths(&cache);
    let rpm = &map["librpm.so.10"];
    assert!(rpm.contains(&PathBuf::from("/usr/lib64/librpm.so.10")));
    assert!(rpm.contains(&PathBuf::from("/opt/evil/librpm.so.10")));
    // Candidates: every existing path in the directories, their hwcap
    // subdirectories and the cache.
    fx.file("lib64/libx.so.1", b"x");
    fx.file("lib64/glibc-hwcaps/x86-64-v3/libx.so.1", b"x");
    fx.file("lib64/tls/libx.so.1", b"x");
    fx.file("opt/elsewhere/libx.so.1", b"x");
    let mut cached: HashMap<String, Vec<PathBuf>> = HashMap::new();
    cached.insert("libx.so.1".to_owned(), vec![fx.root.join("opt/elsewhere/libx.so.1")]);
    let found = candidates("libx.so.1", &[fx.root.join("lib64")], &cached);
    assert_eq!(found.len(), 4, "{found:?}");
}

/// The closure parser reads the needed libraries of a real ELF object
/// (the test binary itself).
#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[test]
fn closure_reads_needed_libraries_of_elf() {
    let exe = std::env::current_exe().unwrap();
    let file = File::open(&exe).unwrap();
    let len = file.metadata().unwrap().len();
    let deps = elf_deps(&file, len).unwrap();
    assert!(deps.needed.iter().any(|n| n.starts_with("libc.so")), "{deps:?}");
    assert!(deps.interp.is_some());
    let text = File::open(Path::new("/etc/hostname"))
        .or_else(|_| File::open("/etc/passwd"))
        .unwrap();
    assert!(elf_deps(&text, 10).is_none());
}
