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
        anchor_scope: vec![fx.root.clone()],
        nsswitch: None,
        openssl_conf: Vec::new(),
        openssl_module_dirs: Vec::new(),
        dlopen_names: Vec::new(),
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
    let mut loader_map: HashMap<String, Vec<PathBuf>> = HashMap::new();
    loader_map.insert("libx.so.1".to_owned(), vec![fx.root.join("opt/elsewhere/libx.so.1")]);
    let found = candidates("libx.so.1", &[fx.root.join("lib64")], &loader_map);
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

/// Audit R3-S2: a run counts only while the home is still the same empty
/// directory: a file planted in it, or another directory put in its place,
/// discards the output.
#[test]
fn rpm_home_rechecked_after_run() {
    use std::os::unix::fs::DirBuilderExt;
    let fx = Fixture::new();
    config(&fx);
    let home = home(&fx);
    let guard = RpmGuard::with_policy(&fx.store, &fx.table, policy(&fx), &home, None).unwrap();
    assert!(guard.accept(&child()));
    std::fs::write(home.join(".rpmmacros"), b"%_pkgverify_level none\n").unwrap();
    assert!(!guard.accept(&child()));
    std::fs::remove_file(home.join(".rpmmacros")).unwrap();
    assert!(guard.accept(&child()));
    // Another empty 0700 directory in its place (made while the home still
    // exists, so it has another inode).
    let other = fx.root.join("rpm-home.other");
    std::fs::DirBuilder::new().mode(0o700).create(&other).unwrap();
    std::fs::remove_dir(&home).unwrap();
    std::fs::rename(&other, &home).unwrap();
    assert!(is_empty_dir(&home));
    assert!(!guard.accept(&child()));
}

/// A policy whose OpenSSL configuration is `etc/pki/tls/openssl.cnf` of
/// the fixture, with the module directory `usr/lib64/ossl-modules`.
fn openssl_policy(fx: &Fixture) -> RpmPolicy {
    let mut p = policy(fx);
    p.anchor_scope = vec![
        fx.root.join("etc/pki/tls"),
        fx.root.join("etc/crypto-policies"),
        fx.root.join("usr/share/crypto-policies"),
    ];
    p.openssl_conf = vec![fx.root.join("etc/pki/tls/openssl.cnf")];
    p.openssl_module_dirs = vec![fx.root.join("usr/lib64/ossl-modules")];
    p
}

/// Audit R3-M1: OpenSSL's configuration is in the snapshot (with its
/// includes, through the crypto-policies link), and a configuration that
/// names a module outside the module directory, or includes a file outside
/// the configuration locations, refuses the guard; so does a governed
/// write to an included file. Modules in the module directory and every
/// module the configuration names are closure roots.
#[test]
fn openssl_module_outside_module_dir_refuses_guard() {
    let fx = Fixture::new();
    config(&fx);
    let root = fx.root.display().to_string();
    let backend = format!("{root}/etc/crypto-policies/back-ends/opensslcnf.config");
    fx.file(
        "usr/share/crypto-policies/DEFAULT/opensslcnf.txt",
        b"CipherString = @SECLEVEL=2\n",
    );
    std::fs::create_dir_all(fx.root.join("etc/crypto-policies/back-ends")).unwrap();
    std::os::unix::fs::symlink(
        fx.root.join("usr/share/crypto-policies/DEFAULT/opensslcnf.txt"),
        &backend,
    )
    .unwrap();
    std::fs::create_dir_all(fx.root.join("usr/lib64/ossl-modules")).unwrap();
    fx.file("var/tmp/x.so", b"\x7fELF planted module");
    let base = format!(
        "openssl_conf = openssl_init\n.include = {backend}\n[openssl_init]\nproviders = provider_sect\n\
         [provider_sect]\ndefault = default_sect\nlegacy = legacy_sect\n[legacy_sect]\nmodule = legacy\nactivate = 1\n"
    );
    let write = |extra: &str| {
        std::fs::write(fx.root.join("etc/pki/tls/openssl.cnf"), format!("{base}{extra}")).unwrap();
    };
    let make = || RpmGuard::with_policy(&fx.store, &fx.table, openssl_policy(&fx), &home(&fx), None);
    fx.file("etc/pki/tls/openssl.cnf", b"");
    write("");
    let guard = make().unwrap();
    let snap: Vec<&Path> = guard.snapshot().paths().collect();
    assert!(snap.iter().any(|p| p.ends_with("etc/pki/tls/openssl.cnf")), "{snap:?}");
    assert!(
        snap.iter()
            .any(|p| p.ends_with("usr/share/crypto-policies/DEFAULT/opensslcnf.txt")),
        "{snap:?}"
    );
    assert!(guard.accept(&child()));
    // The attack: a provider section naming a planted module.
    write(&format!("[evil_sect]\nmodule = {root}/var/tmp/x.so\n"));
    assert!(!guard.accept(&child()));
    assert!(matches!(make(), Err(RpmUnavailable::Refused { .. })));
    let refused_by = |extra: String| {
        write(&extra);
        make().is_err()
    };
    for extra in [
        format!("[e]\nmodule = {root}/usr/lib64/ossl-modules/../../../var/tmp/x.so\n"),
        format!("[e]\ndynamic_path = {root}/var/tmp/x.so\n"),
        format!("[e]\n0.SO_PATH = {root}/var/tmp/x.so\n"),
        format!("[e]\nDIR_ADD = {root}/var/tmp\n"),
        format!("[e]\nmod\\\nule = {root}/var/tmp/x.so\n"),
        "[e]\nmodule = $ENV::HOME/x.so\n".to_owned(),
        "[e]\nmodule = sub/x.so\n".to_owned(),
        format!(".include {root}/var/tmp/x.cnf\n"),
        ".include x.cnf\n".to_owned(),
        // R4-S1: OpenSSL does not continue a line ending in `\\\`, so the
        // module key on the next line is read; a provider or engine named by
        // a path; `engine_id` and the dynamic engine's `ID`.
        format!("[e]\nfoo = abc\\\\\\\nmodule = {root}/var/tmp/x.so\n"),
        format!("[provider_sect]\nx.{root}/var/tmp/x.so = s\n"),
        "[provider_sect]\nx.../../../var/tmp/x.so = s\n".to_owned(),
        format!("[e]\nengine_id = {root}/var/tmp/x.so\n"),
        format!("[e]\nID = {root}/var/tmp/x.so\n"),
    ] {
        assert!(refused_by(extra.clone()), "{extra}");
    }
    // R4-S1: an included directory's `*.cnf` and `*.conf` files are read in
    // any case, as OpenSSL reads them.
    std::fs::create_dir_all(fx.root.join("etc/pki/tls/openssl.d")).unwrap();
    let include_dir = format!(".include {root}/etc/pki/tls/openssl.d\n");
    fx.file("etc/pki/tls/openssl.d/a.Conf", b"# nothing\n");
    write(&include_dir);
    let snap: Vec<PathBuf> = make().unwrap().snapshot().paths().map(Path::to_path_buf).collect();
    assert!(snap.iter().any(|p| p.ends_with("openssl.d/a.Conf")), "{snap:?}");
    fx.file(
        "etc/pki/tls/openssl.d/z.CNF",
        format!("[e]\nmodule = {root}/var/tmp/x.so\n").as_bytes(),
    );
    assert!(refused_by(include_dir));
    std::fs::remove_dir_all(fx.root.join("etc/pki/tls/openssl.d")).unwrap();
    // A module the configuration names inside the module directory, and
    // every shared object there, is a closure root (here not ELF: refused).
    fx.file("usr/lib64/ossl-modules/pkcs11.so", b"not an ELF object");
    assert!(refused_by(format!(
        "[e]\nmodule = {root}/usr/lib64/ossl-modules/pkcs11.so\n"
    )));
    assert!(refused_by(String::new()));
    std::fs::remove_file(fx.root.join("usr/lib64/ossl-modules/pkcs11.so")).unwrap();
    assert!(!refused_by(format!(
        "[e]\nmodule = {root}/usr/lib64/ossl-modules/absent.so\n"
    )));
    // A governed write to an included file.
    write("");
    let obj = fx
        .table
        .obj_key(&fx.open("usr/share/crypto-policies/DEFAULT/opensslcnf.txt"))
        .unwrap();
    fx.store
        .record_gov_written(obj, GovWritten { tree_id: 9, at_ms: 1 })
        .unwrap();
    assert!(make().is_err());
}

/// The OpenSSL directives that load files, and the values this check
/// refuses to resolve.
#[test]
fn openssl_directives_parsed_strictly() {
    use OpensslDirective::{Include, Module, ModuleDir};
    let text = "# comment module = /x\n.include /etc/crypto-policies/back-ends/opensslcnf.config\n\
                .include=/etc/pki/tls/openssl.d\n[provider_sect]\nfips = fips_sect\n[fips_sect]\n\
                MODULE = fips\nactivate = 1\n[engine]\nsec::dynamic_path = /usr/lib64/engines-3/afalg.so\n\
                1.dir_add = /usr/lib64/engines-3\nmodule-mac = 00:11\n";
    assert_eq!(
        openssl_directives(text).unwrap(),
        vec![
            Include("/etc/crypto-policies/back-ends/opensslcnf.config".to_owned()),
            Include("/etc/pki/tls/openssl.d".to_owned()),
            Module("fips".to_owned()),
            Module("/usr/lib64/engines-3/afalg.so".to_owned()),
            ModuleDir("/usr/lib64/engines-3".to_owned()),
        ]
    );
    // A continuation joins the key; a value with a quote, an escape, an
    // expansion or `..` is not resolved.
    assert_eq!(
        openssl_directives("so_\\\npath = /tmp/x.so\n").unwrap(),
        vec![Module("/tmp/x.so".to_owned())]
    );
    // R4-S1: as in OpenSSL, a line continues only when its last byte is a
    // backslash and the byte before it is not, so neither `\\\` nor `\\`
    // at the end hides the next line.
    for ending in ["\\\\\\", "\\\\"] {
        assert_eq!(
            openssl_directives(&format!("foo = abc{ending}\nmodule = /tmp/x.so\n")).unwrap(),
            vec![Module("/tmp/x.so".to_owned())],
            "{ending}"
        );
    }
    // R4-S1: `engine_id` and the dynamic engine's `ID` name code to load.
    assert_eq!(
        openssl_directives("[e]\nengine_id = afalg\n[d]\nID = pkcs11\n").unwrap(),
        vec![Module("afalg".to_owned()), Module("pkcs11".to_owned())]
    );
    for bad in [
        "module = \"/tmp/x.so\"\n",
        "module = /a\\#/../x.so\n",
        "module = ${dir}/x.so\n",
        "module = /usr/lib64/ossl-modules/../x.so\n",
        "module = a b\n",
        ".include /etc/pki/tls/../../tmp\n",
        // R4-S1: a key naming a path is a provider or engine loaded by path.
        "[provider_sect]\nx./tmp/x.so = s\n",
        "[provider_sect]\nx.../../../tmp/x.so = s\n",
    ] {
        assert!(openssl_directives(bad).is_none(), "{bad}");
    }
}

/// R3-2: the modules of every service the name service switch names are
/// closure roots (a fake one, not ELF, refuses the guard), a service name
/// that would make another module path refuses, and a governed write to
/// the configuration refuses.
#[test]
fn nss_modules_are_closure_roots() {
    assert_eq!(
        nss_services("passwd: files sss\nhosts: files [NOTFOUND=return] dns myhostname\n# x: y\nbad line\n")
            .unwrap()
            .into_iter()
            .collect::<Vec<_>>(),
        vec!["dns", "files", "myhostname", "sss"]
    );
    assert!(nss_services("passwd: files ../../tmp/x\n").is_none());
    assert!(nss_services("passwd: files [NOTFOUND=return\n").is_none());
    let fx = Fixture::new();
    config(&fx);
    fx.file(
        "etc/nsswitch.conf",
        b"passwd: files sss\ngroup: files [SUCCESS=merge] systemd\n",
    );
    std::fs::create_dir_all(fx.root.join("lib64")).unwrap();
    let mut p = policy(&fx);
    p.nsswitch = Some(fx.root.join("etc/nsswitch.conf"));
    p.lib_dirs = vec![fx.root.join("lib64")];
    let make = |p: &RpmPolicy| RpmGuard::with_policy(&fx.store, &fx.table, p.clone(), &home(&fx), None);
    let guard = make(&p).unwrap();
    assert!(guard.snapshot().paths().any(|q| q.ends_with("etc/nsswitch.conf")));
    fx.file("lib64/libnss_systemd.so.2", b"not an ELF object");
    assert!(!guard.accept(&child()));
    assert!(make(&p).is_err());
    std::fs::remove_file(fx.root.join("lib64/libnss_systemd.so.2")).unwrap();
    assert!(make(&p).is_ok());
    std::fs::write(fx.root.join("etc/nsswitch.conf"), b"passwd: files x/../../evil\n").unwrap();
    assert!(make(&p).is_err());
    std::fs::write(fx.root.join("etc/nsswitch.conf"), b"passwd: files\n").unwrap();
    let obj = fx.table.obj_key(&fx.open("etc/nsswitch.conf")).unwrap();
    fx.store
        .record_gov_written(obj, GovWritten { tree_id: 9, at_ms: 1 })
        .unwrap();
    assert!(make(&p).is_err());
    // Outside the configuration locations.
    p.anchor_scope = vec![fx.root.join("etc/ld.so.conf")];
    fx.store.remove_gov_written(obj).unwrap();
    assert!(make(&p).is_err());
}

/// The loader's files must lie in the configuration locations in
/// trust-anchors, as named and after links are resolved: an `include`
/// outside them, or a preload list linked out of them, refuses.
#[test]
fn loader_files_outside_trust_anchors_refuse() {
    let fx = Fixture::new();
    config(&fx);
    let root = fx.root.display().to_string();
    let mut p = policy(&fx);
    p.anchor_scope = vec![
        fx.root.join("etc/ld.so.conf"),
        fx.root.join("etc/ld.so.conf.d"),
        fx.root.join("etc/ld.so.preload"),
    ];
    p.loader_conf = Some(fx.root.join("etc/ld.so.conf"));
    p.loader_preload = Some(fx.root.join("etc/ld.so.preload"));
    let make = |p: &RpmPolicy| RpmGuard::with_policy(&fx.store, &fx.table, p.clone(), &home(&fx), None);
    fx.file("etc/ld.so.conf", b"include ld.so.conf.d/*.conf\n");
    fx.file("etc/ld.so.conf.d/a.conf", b"/opt/a/lib\n");
    assert!(make(&p).is_ok());
    fx.file("opt/conf.d/b.conf", b"/opt/b/lib\n");
    std::fs::write(
        fx.root.join("etc/ld.so.conf"),
        format!("include ld.so.conf.d/*.conf\ninclude {root}/opt/conf.d/*.conf\n"),
    )
    .unwrap();
    assert!(make(&p).is_err());
    fx.file("etc/ld.so.conf", b"include ld.so.conf.d/*.conf\n");
    fx.file("opt/preload", b"\n");
    std::os::unix::fs::symlink(fx.root.join("opt/preload"), fx.root.join("etc/ld.so.preload")).unwrap();
    assert!(make(&p).is_err());
}

/// Audit R4-S2: a configuration root that is a link would make its target
/// rpm's configuration; it refuses the guard. Inner links are compared with
/// the roots as named.
#[test]
fn rpm_config_root_link_refuses_guard() {
    let fx = Fixture::new();
    fx.file("usr/lib/rpm/macros", b"%_dbpath /var/lib/rpm\n");
    fx.file("etc/rpmrc", b"optflags: x86_64 -O2\n");
    fx.file("var/tmp/r/macros.evil", b"%__evil %(id)\n");
    std::fs::create_dir_all(fx.root.join("etc")).unwrap();
    let make = || RpmGuard::with_policy(&fx.store, &fx.table, policy(&fx), &home(&fx), None);
    std::fs::create_dir_all(fx.root.join("etc/rpm")).unwrap();
    assert!(make().is_ok());
    std::fs::remove_dir(fx.root.join("etc/rpm")).unwrap();
    std::os::unix::fs::symlink(fx.root.join("var/tmp/r"), fx.root.join("etc/rpm")).unwrap();
    assert!(matches!(make(), Err(RpmUnavailable::Refused { .. })));
    // A link to another root, as named, stays allowed.
    std::fs::remove_file(fx.root.join("etc/rpm")).unwrap();
    std::fs::create_dir_all(fx.root.join("etc/rpm")).unwrap();
    std::os::unix::fs::symlink(fx.root.join("usr/lib/rpm/macros"), fx.root.join("etc/rpm/macros.inner")).unwrap();
    assert!(make().is_ok());
}

/// Audit R4-S3: the scope is compared as named. A scope entry whose parent
/// directory is a link refuses the guard, so moving or linking a parent
/// cannot widen it.
#[test]
fn scope_entry_under_linked_parent_refuses_guard() {
    let fx = Fixture::new();
    config(&fx);
    let make = |p: &RpmPolicy| RpmGuard::with_policy(&fx.store, &fx.table, p.clone(), &home(&fx), None);
    fx.file("opt/pki/tls/openssl.cnf", b"# nothing\n");
    let mut p = policy(&fx);
    p.anchor_scope = vec![fx.root.join("opt/pki/tls")];
    assert!(make(&p).is_ok());
    std::fs::create_dir_all(fx.root.join("etc")).unwrap();
    std::os::unix::fs::symlink(fx.root.join("opt/pki"), fx.root.join("etc/pki")).unwrap();
    p.anchor_scope = vec![fx.root.join("etc/pki/tls")];
    assert!(matches!(make(&p), Err(RpmUnavailable::Refused { .. })));
    // `within` resolves nothing: the target of the link is not in scope.
    assert!(!within(&fx.root.join("opt/pki/tls/openssl.cnf"), &p.anchor_scope));
    assert!(within(&fx.root.join("etc/pki/tls/openssl.cnf"), &p.anchor_scope));
}
