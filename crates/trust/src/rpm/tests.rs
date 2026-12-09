#![allow(clippy::indexing_slicing)]
// Clippy does not treat the `cfg(all(test, unix))` gate as a test context.
#![allow(clippy::unwrap_used)]

use super::*;

/// A v4 public-key packet body: version, creation time, algorithm (RSA) and
/// two MPIs. The bytes need not be a valid key: fingerprints are computed
/// from the packet without signature arithmetic.
fn key_body(seed: u8) -> Vec<u8> {
    let mut body = vec![4, 0x5f, 0x00, 0x00, seed, 1];
    body.extend_from_slice(&[0x00, 0x10, 0xc0 | seed, seed]); // MPI n, 16 bits
    body.extend_from_slice(&[0x00, 0x11, 0x01, 0x00, 0x01]); // MPI e = 65537
    body
}

/// An old-format public-key packet (tag 6) around `body`.
fn key_packet(body: &[u8]) -> Vec<u8> {
    let mut out = vec![0x99, 0, u8::try_from(body.len()).unwrap()];
    out.extend_from_slice(body);
    out
}

fn base64_encode(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn armored(packets: &[u8]) -> String {
    format!(
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\nVersion: test\n\n{}\n=AAAA\n-----END PGP PUBLIC KEY BLOCK-----\n",
        base64_encode(packets)
    )
}

fn expected_v4(body: &[u8]) -> Fingerprint {
    let mut h = <sha1::Sha1 as sha1::Digest>::new();
    sha1::Digest::update(&mut h, [0x99, 0, u8::try_from(body.len()).unwrap()]);
    sha1::Digest::update(&mut h, body);
    Fingerprint {
        version: 4,
        bytes: sha1::Digest::finalize(h).to_vec(),
    }
}

#[test]
fn fingerprints_from_armored_and_binary_keys() {
    let body = key_body(7);
    let packet = key_packet(&body);
    let fp = expected_v4(&body);
    assert_eq!(key_fingerprints(&packet), vec![fp.clone()]);
    assert_eq!(key_fingerprints(armored(&packet).as_bytes()), vec![fp.clone()]);
    // A new-format subkey packet (tag 14) is listed as well.
    let sub = key_body(9);
    let mut both = packet;
    both.push(0xc0 | 0x0e);
    both.push(u8::try_from(sub.len()).unwrap());
    both.extend_from_slice(&sub);
    assert_eq!(key_fingerprints(&both).len(), 2);
    // Key ID: low 64 bits; rpm 4.16 reports the low 32.
    let hex = fp.to_hex();
    assert_eq!(fp.key_id_hex(), hex[24..]);
    assert!(fp.matches_id(&hex[32..]));
    assert!(fp.matches_id(&hex[24..].to_ascii_uppercase()));
    assert!(!fp.matches_id(&hex[..8]));
    assert_eq!(key_fingerprints(b"not a key"), Vec::<Fingerprint>::new());
    assert_eq!(base64_decode(&base64_encode(b"round trip!")).unwrap(), b"round trip!");
}

#[test]
fn repo_key_files_from_enabled_gpgcheck_repositories() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("etc/yum.repos.d")).unwrap();
    std::fs::write(root.join("etc/os-release"), "ID=fedora\nVERSION_ID=40\n").unwrap();
    std::fs::write(
        root.join("etc/yum.repos.d/fedora.repo"),
        "[fedora]\nname=Fedora\nenabled=1\ngpgcheck=1\n\
         gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-$releasever-$basearch\n\
         \x20      file:///etc/pki/rpm-gpg/RPM-GPG-KEY-extra\n\
         [nocheck]\nenabled=1\ngpgcheck=0\ngpgkey=file:///etc/pki/rpm-gpg/NOCHECK\n\
         [disabled]\nenabled=0\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/DISABLED\n\
         [remote]\ngpgcheck=1\ngpgkey=https://example.org/key https://example.org/other\n\
         [unknownvar]\ngpgcheck=1\ngpgkey=file:///etc/pki/rpm-gpg/KEY-$nosuchvar\n\
         [unprotected]\ngpgcheck=1\ngpgkey=file:///opt/vendor/KEY file:///srv/KEY\n\
         [suse]\ngpgcheck=1\ngpgkey=file:///usr/lib/rpm/gnupg/gpg-pubkey-1.asc\n",
    )
    .unwrap();
    let keys = repo_key_files(root);
    let arch = std::env::consts::ARCH;
    assert_eq!(
        keys,
        vec![
            root.join("etc/pki/rpm-gpg/RPM-GPG-KEY-extra"),
            root.join(format!("etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-40-{arch}")),
            root.join("usr/lib/rpm/gnupg/gpg-pubkey-1.asc"),
        ]
    );
}

/// Audit R2-S2: key files are read only inside the protected key
/// locations. A distribution key that links to another file of the same
/// directory resolves; a link out of the locations does not.
#[test]
fn repo_key_files_only_from_protected_locations() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let gpg = root.join("etc/pki/rpm-gpg");
    std::fs::create_dir_all(&gpg).unwrap();
    std::fs::create_dir_all(root.join("opt")).unwrap();
    std::fs::write(gpg.join("RPM-GPG-KEY-fedora-40-primary"), b"key").unwrap();
    std::fs::write(root.join("opt/planted"), b"key").unwrap();
    std::os::unix::fs::symlink(
        "RPM-GPG-KEY-fedora-40-primary",
        gpg.join("RPM-GPG-KEY-fedora-40-x86_64"),
    )
    .unwrap();
    std::os::unix::fs::symlink(root.join("opt/planted"), gpg.join("RPM-GPG-KEY-planted")).unwrap();
    let real = std::fs::canonicalize(gpg.join("RPM-GPG-KEY-fedora-40-primary")).unwrap();
    assert_eq!(
        protected_key_file(root, &gpg.join("RPM-GPG-KEY-fedora-40-x86_64")),
        Some(real.clone())
    );
    assert_eq!(protected_key_file(root, &real), Some(real));
    assert_eq!(protected_key_file(root, &gpg.join("RPM-GPG-KEY-planted")), None);
    assert_eq!(protected_key_file(root, &root.join("opt/planted")), None);
    assert_eq!(protected_key_file(root, &gpg.join("missing")), None);
}

/// Every location sd's rpm runs read from is in the compiled
/// `trust-anchors` set, so governed writes there are refused or recorded
/// (audit R2-M1, R2-S2; the loader, NSS and OpenSSL locations of R3-2 and
/// R3-M1).
#[test]
fn rpm_configuration_and_key_locations_are_trust_anchors() {
    let sets = crate::objsets::ObjectSets::compiled(&crate::pattern::Homes {
        homes: vec!["/root".to_owned()],
    });
    let probes = [
        "/etc/rpm/macros.dist",
        "/etc/rpm/x86_64-linux/macros",
        "/usr/lib/rpm/macros",
        "/usr/lib/rpm/macros.d/macros.python",
        "/usr/lib/rpm/rpmrc",
        "/usr/lib/rpm/platform/x86_64-linux/macros",
        "/usr/lib/rpm/redhat/macros",
        "/etc/rpmrc",
        "/etc/popt",
        "/etc/popt.d/local",
        "/etc/pki/rpm-gpg/RPM-GPG-KEY-fedora",
        "/usr/share/distribution-gpg-keys/fedora/RPM-GPG-KEY-fedora-40-primary",
        "/usr/lib/rpm/gnupg/gpg-pubkey-1.asc",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d/libc.conf",
        "/etc/ld.so.cache",
        "/etc/ld.so.preload",
        "/etc/nsswitch.conf",
        "/etc/authselect/nsswitch.conf",
        "/etc/pki/tls/openssl.cnf",
        "/etc/pki/tls/openssl.d/pkcs11.conf",
        "/etc/ssl/openssl.cnf",
        "/etc/ssl/openssl.cnf.d/local.cnf",
        "/usr/lib/ssl/openssl.cnf",
        "/etc/crypto-policies/back-ends/opensslcnf.config",
        "/usr/share/crypto-policies/DEFAULT/opensslcnf.txt",
    ];
    for probe in probes {
        assert!(
            sets.sets_of(Path::new(probe))
                .has(crate::objsets::SetMask::TRUST_ANCHORS),
            "{probe}"
        );
    }
    for root in RPM_CONFIG_PATHS
        .iter()
        .chain(KEY_LOCATIONS.iter())
        .chain(ANCHOR_SCOPE.iter())
    {
        assert!(probes.iter().any(|p| p.starts_with(root)), "{root} has no probe");
    }
}

/// Design 1.1 (revision 6.1): keyring records and key files a governed
/// process wrote never reach the private keyring.
#[test]
fn rpm_key_from_governed_transaction_not_in_private_keyring() {
    let trusted = key_packet(&key_body(1));
    let governed_file = key_packet(&key_body(2));
    let governed_record = armored(&key_packet(&key_body(3)));
    let sources = vec![
        KeySource {
            origin: "/etc/pki/rpm-gpg/RPM-GPG-KEY-os".to_owned(),
            material: trusted.clone(),
            governed: false,
        },
        KeySource {
            origin: "/etc/pki/rpm-gpg/RPM-GPG-KEY-planted".to_owned(),
            material: governed_file.clone(),
            governed: true,
        },
        KeySource {
            origin: "gpg-pubkey".to_owned(),
            material: governed_record.clone().into_bytes(),
            governed: true,
        },
        KeySource {
            origin: "/etc/pki/rpm-gpg/empty".to_owned(),
            material: b"no key here".to_vec(),
            governed: false,
        },
    ];
    let selected = select_keys(&sources);
    assert_eq!(selected.len(), 1);
    let fps: Vec<Fingerprint> = selected.iter().flat_map(|(_, f)| f.clone()).collect();
    assert_eq!(fps, key_fingerprints(&trusted));
    assert!(!fps.contains(&key_fingerprints(&governed_file)[0]));
    assert!(!fps.contains(&key_fingerprints(governed_record.as_bytes())[0]));
    // Records of the query output are split per record.
    let out = format!("{governed_record}\n{RECORD_END}\n{}\n{RECORD_END}\n", armored(&trusted));
    assert_eq!(pubkey_records(&out).len(), 2);
}

/// Design 1.1 and audit R2-M1: rpmkeys by absolute path; the environment
/// cleared to `LC_ALL=C`, `PATH=/usr/bin:/bin` and `HOME` and
/// `XDG_CONFIG_HOME` naming sd's own rpm home (never `/root`); every
/// verification macro pinned on the command line; the archive passed as
/// standard input.
#[test]
fn rpmkeys_run_with_clean_env_and_absolute_path() {
    let home = Path::new("/var/lib/prx-sd/rpm-home");
    let keyring = Path::new("/var/lib/prx-sd/rpm-keyring");
    let inv = checksig_invocation(home, keyring);
    assert_eq!(inv.program, Path::new("/usr/bin/rpmkeys"));
    assert!(inv.program.is_absolute());
    let env: Vec<(&str, String)> = inv
        .env
        .iter()
        .map(|(k, v)| (*k, v.to_string_lossy().into_owned()))
        .collect();
    assert_eq!(
        env,
        vec![
            ("LC_ALL", "C".to_owned()),
            ("PATH", "/usr/bin:/bin".to_owned()),
            ("HOME", home.to_string_lossy().into_owned()),
            ("XDG_CONFIG_HOME", home.to_string_lossy().into_owned()),
        ]
    );
    let args: Vec<String> = inv.args.iter().map(|a| a.to_string_lossy().into_owned()).collect();
    let pos = |a: &str| args.iter().position(|x| x == a).unwrap();
    assert_eq!(args[pos("--dbpath") + 1], keyring.to_string_lossy());
    let defines: Vec<&str> = args
        .iter()
        .enumerate()
        .filter(|(_, a)| *a == "--define")
        .map(|(i, _)| args[i + 1].as_str())
        .collect();
    for pinned in [
        "_pkgverify_level signature",
        "_pkgverify_flags 0",
        "_vsflags_verify 0",
        "_vsflags_query 0",
        "_keyring rpmdb",
        "_keyringpath /var/lib/prx-sd/rpm-keyring/pubkeys/",
    ] {
        assert!(defines.contains(&pinned), "{pinned} not pinned: {defines:?}");
    }
    // The pinned macros come before the operation.
    assert!(pos("--checksig") > args.iter().rposition(|a| a == "--define").unwrap());
    assert_eq!(args.last().map(String::as_str), Some(ARCHIVE_ARG));
    let cmd = inv.command();
    assert_eq!(cmd.get_program(), "/usr/bin/rpmkeys");
    let envs: Vec<(String, Option<String>)> = cmd
        .get_envs()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.map(|v| v.to_string_lossy().into_owned()),
            )
        })
        .collect();
    assert_eq!(envs.len(), 4);
    assert!(envs.contains(&("HOME".to_owned(), Some(home.to_string_lossy().into_owned()))));
    assert!(!envs.iter().any(|(_, v)| v.as_deref() == Some("/root")));
    // Every other rpm run uses the same discipline.
    for other in [
        archive_query_invocation(home, keyring),
        pubkey_query(home, Path::new("/var/lib/rpm")),
        installed_query(home, Path::new("/var/lib/rpm")),
        initdb_invocation(home, keyring),
        import_invocation(home, keyring, Path::new("/k.asc")),
    ] {
        assert!(other.program.is_absolute());
        assert_eq!(other.env, inv.env);
        assert!(other.args.iter().any(|a| a == "--dbpath"));
        assert!(other.args.iter().any(|a| a == "_pkgverify_flags 0"));
        assert!(other.args.iter().any(|a| a == "_vsflags_verify 0"));
    }
}

/// Design 1.1: an archive passes only on exit 0 with every signature `OK`
/// against the private keyring; a missing signature, `NOKEY`,
/// `NOTTRUSTED` or `BAD` fails, and the system database is never named.
#[test]
fn rpm_archive_verified_against_private_keyring_only() {
    let ok = "/proc/self/fd/0:\n    Header V4 RSA/SHA256 Signature, key ID fd431d51: OK\n    Header SHA256 digest: OK\n    \
              Payload SHA256 digest: OK\n    V4 RSA/SHA256 Signature, key ID fd431d51: OK\n";
    assert!(checksig_passed(true, ok));
    assert!(!checksig_passed(false, ok));
    let nokey = ok.replace("fd431d51: OK", "fd431d51: NOKEY");
    assert!(!checksig_passed(true, &nokey));
    assert!(!checksig_passed(
        true,
        &ok.replace("fd431d51: OK", "fd431d51: NOTTRUSTED")
    ));
    assert!(!checksig_passed(true, &ok.replace("fd431d51: OK", "fd431d51: BAD")));
    let unsigned = "/proc/self/fd/0:\n    Header SHA256 digest: OK\n    Payload SHA256 digest: OK\n";
    assert!(!checksig_passed(true, unsigned));
    assert!(!checksig_passed(true, "/proc/self/fd/0: digests SIGNATURES NOT OK\n"));
    let inv = checksig_invocation(
        Path::new("/var/lib/prx-sd/rpm-home"),
        Path::new("/var/lib/prx-sd/rpm-keyring"),
    );
    for system in RPM_DB_PATHS {
        assert!(!inv.args.iter().any(|a| a.to_string_lossy().contains(system)));
    }
}

fn keyring_with(fp: &Fingerprint, others: &[Fingerprint]) -> KeyringView {
    let mut system = vec![fp.clone()];
    system.extend_from_slice(others);
    KeyringView {
        private: std::iter::once(fp.clone()).collect(),
        system,
    }
}

/// Design 1.1 (revision 6.1): the stored signature tags are not a verified
/// result. A package installed with `--nosignature` has no header check
/// result of its own unless rpm verified the header; an unsigned header,
/// one with a key the keyring lacks, or a failed one gives no signed origin.
#[test]
fn rpm_nosignature_install_gives_no_signed_origin() {
    let fp = expected_v4(&key_body(5));
    let id = &fp.to_hex()[32..];
    let keyring = keyring_with(&fp, &[]);
    let sha = Sha256::digest(b"bash binary").to_hex();
    let out = format!(
        "H\t11\t1\n11\tbash\t5.2-1.fc40\tx86_64\t8\t/usr/bin/bash\t{sha}\n\
         H\t12\t1\n12\tlocal\t1.0-1\tx86_64\t8\t/usr/bin/local\t{sha}\n\
         H\t13\t1\n13\tforeign\t1.0-1\tx86_64\t8\t/usr/bin/foreign\t{sha}\n\
         H\t14\t1\n14\tbroken\t1.0-1\tx86_64\t8\t/usr/bin/broken\t{sha}\n"
    );
    let debug = format!(
        "D: loading keyring from rpmdb\n\
         D:  read h#      11 Header V4 RSA/SHA256 Signature, key ID {id}: OK\n\
         D:  read h#      12 Header SHA256 digest: OK\n\
         D:  read h#      13 Header V4 RSA/SHA256 Signature, key ID 01020304: NOKEY\n\
         error: rpmdbNextIterator: skipping h#      14 Header V4 RSA/SHA256 Signature, key ID {id}: BAD\n"
    );
    let (pkgs, holds) = installed_packages(&out, &debug, &keyring);
    assert!(holds);
    let signed = |n: &str| pkgs.iter().find(|p| p.name == n).unwrap().signed_origin;
    assert!(signed("bash"));
    assert!(!signed("local"));
    assert!(!signed("foreign"));
    assert!(!signed("broken"));
    // Without any per-header result (KC-19 not holding), nothing is signed.
    let (pkgs, holds) = installed_packages(&out, "D: nothing reported\n", &keyring);
    assert!(!holds);
    assert!(pkgs.iter().all(|p| !p.signed_origin));
}

/// Audit R3-S1: the installed-query output is framed by a per-header file
/// count that header data cannot forge. A file name holding a newline and
/// tabs that makes an extra line for a signed header (or for any header),
/// a duplicate header line, a file line without a header, or a malformed
/// line refuses the whole result: no packages, no signed origin.
#[test]
fn installed_query_output_framing_is_checked() {
    let fp = expected_v4(&key_body(5));
    let id = &fp.to_hex()[32..];
    let keyring = keyring_with(&fp, &[]);
    let sha = Sha256::digest(b"bash binary").to_hex();
    let debug = format!(
        "D:  read h#      11 Header V4 RSA/SHA256 Signature, key ID {id}: OK\n\
         D:  read h#      12 Header SHA256 digest: OK\n"
    );
    let bash = format!("H\t11\t1\n11\tbash\t5.2-1.fc40\tx86_64\t8\t/usr/bin/bash\t{sha}\n");
    // A header with no files prints its scalars once, with `(none)`.
    let meta = "H\t15\t(none)\n15\tbasesystem\t11-1\tnoarch\t(none)\t(none)\t(none)\n";
    let (pkgs, holds) = installed_packages(&format!("{bash}{meta}"), &debug, &keyring);
    assert!(holds);
    assert_eq!(pkgs.len(), 2);
    assert_eq!(
        pkgs.iter().find(|p| p.name == "basesystem").unwrap().files,
        Vec::<(PathBuf, Option<FileDigest>)>::new()
    );
    assert!(pkgs.iter().find(|p| p.name == "bash").unwrap().signed_origin);
    // The injection: an unsigned header (12) whose one file name carries a
    // newline and a complete line for the signed header 11.
    let injected = format!(
        "{bash}H\t12\t1\n12\tlocal\t1.0-1\tx86_64\t8\t/usr/bin/local\t{sha}\n\
         11\tbash\t5.2-1.fc40\tx86_64\t8\t/usr/bin/evil\t{sha}\n"
    );
    let refused = |out: &str| installed_packages(out, &debug, &keyring) == (Vec::new(), false);
    assert!(refused(&injected));
    for bad in [
        // a second header line for 11
        format!("{bash}H\t11\t0\n"),
        // a file line with no header line
        format!("{bash}12\tlocal\t1.0-1\tx86_64\t8\t/usr/bin/local\t{sha}\n"),
        // fewer lines than the count
        format!("{bash}H\t12\t2\n12\tlocal\t1.0-1\tx86_64\t8\t/usr/bin/local\t{sha}\n"),
        // a header with files and no lines
        format!("{bash}H\t12\t1\n"),
        // a malformed line, a relative path, a header with a bad count
        format!("{bash}12\tlocal\t1.0-1\n"),
        format!("{bash}H\t12\t1\n12\tlocal\t1.0-1\tx86_64\t8\tusr/bin/local\t{sha}\n"),
        format!("{bash}H\t12\tmany\n"),
        // a `(none)` line for a header that has files
        format!(
            "{bash}H\t12\t1\n12\tlocal\t1.0-1\tx86_64\t8\t/usr/bin/local\t{sha}\n12\tlocal\t1.0-1\tx86_64\t(none)\t(none)\t(none)\n"
        ),
    ] {
        assert!(refused(&bad), "{bad}");
    }
}

/// Audit R2-S1: only lines of rpm's own `D: read h# <n> <message>` shape
/// count, and only rpm's own message shapes verify. A stray line that
/// merely contains `h#` and a verified-looking message cannot upgrade a
/// digest-only header; `skipping h#` anywhere can only make it fail.
#[test]
fn header_check_lines_are_parsed_strictly() {
    let id = "fd431d51";
    let debug = format!(
        "D:  read h#      21 Header SHA256 digest: OK\n\
         warning: package h#      21 Header V4 RSA/SHA256 Signature, key ID {id}: OK\n\
         D: loaded h#      21 Header V4 RSA/SHA256 Signature, key ID {id}: OK\n\
         xD:  read h#      21 Header V4 RSA/SHA256 Signature, key ID {id}: OK\n\
         D:  read h#22 Header V4 RSA/SHA256 Signature, key ID {id}: OK\n\
         D:  read h#      23 Header V4 RSA/SHA256 Signature, key ID {id}: OK\n\
         D:  read h#      24 Header V4 RSA/SHA256 Signature, key ID zz431d51: OK\n\
         D:  read h#      25 Header V4 RSA/SHA256 Signature, key ID {id}: OK trailing\n\
         D:  read h#      26 Header V4 RSA/SHA256 Signature, key ID {id}: OK\n\
         error: rpmdbNextIterator: skipping h#      26 Header V4 RSA/SHA256 Signature, key ID {id}: BAD\n\
         D:  read h#      27 Header V4 RSA/SHA256 Signature, key ID {id}: NOKEY\n\
         D:  read h#      28 Header SHA256 digest: BAD\n"
    );
    let checks = header_checks(&debug);
    assert_eq!(checks.get(&21), Some(&HeaderCheck::Unsigned));
    assert_eq!(checks.get(&22), None);
    assert_eq!(checks.get(&23), Some(&HeaderCheck::Verified { key_id: id.to_owned() }));
    assert_eq!(checks.get(&24), Some(&HeaderCheck::Failed));
    assert_eq!(checks.get(&25), Some(&HeaderCheck::Failed));
    assert_eq!(checks.get(&26), Some(&HeaderCheck::Failed));
    assert_eq!(checks.get(&27), Some(&HeaderCheck::NoKey { key_id: id.to_owned() }));
    assert_eq!(checks.get(&28), Some(&HeaderCheck::Failed));
}

/// The key-ID uniqueness rule of KC-19: a header verified by a key ID that
/// two system keys share, or by a system key outside the private keyring,
/// is not signed.
#[test]
fn rpm_header_key_id_must_be_unique_and_private() {
    let fp = expected_v4(&key_body(5));
    let id = fp.to_hex()[32..].to_owned();
    assert!(keyring_with(&fp, &[]).signed_by(&id));
    let mut twin = fp.clone();
    twin.bytes[0] ^= 0xff; // same low 32 bits, other key
    assert!(!keyring_with(&fp, &[twin]).signed_by(&id));
    let outside = KeyringView {
        private: BTreeSet::new(),
        system: vec![fp],
    };
    assert!(!outside.signed_by(&id));
}

/// Set to `1` by the gate on the KC-19 lane (RHEL 9 compatible and Fedora
/// images, `/usr` and the temporary directory on one filesystem).
#[cfg(target_os = "linux")]
const KC19_LANE_ENV: &str = "PRX_SD_KC19_LANE";

/// KC-19 on the RHEL 9 compatible and Fedora matrix images (B0-L1 10.2):
/// with signature checking required, rpm's database reads report a header
/// check per installed package, and a distribution package is signed by a
/// key of the private keyring built from the image's repository keys.
/// Where KC-19 does not hold, no installed package has a signed origin
/// (fail-safe). Elsewhere (no rpm, other distributions) it has nothing to
/// check. Read-only: it queries the system database and builds the private
/// keyring in a temporary directory.
///
/// On the KC-19 lane the gate sets [`KC19_LANE_ENV`] to `1`, and every
/// reason to return early fails the test instead (audit R3-S3), so a
/// fixture problem cannot pass as a measurement.
#[cfg(target_os = "linux")]
#[test]
fn rpm_baseline_header_signature_verified_or_no_origin() {
    let lane = std::env::var(KC19_LANE_ENV).is_ok_and(|v| v == "1");
    let skip = |why: &str| assert!(!lane, "KC-19 lane: {why}");
    let os_release = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let rpm_family = ["fedora", "rhel", "rocky", "almalinux", "centos"].iter().any(|id| {
        os_release
            .lines()
            .any(|l| l == format!("ID={id}") || l == format!("ID=\"{id}\""))
    });
    if !rpm_family || !Path::new(RPM_BINARY).exists() || system_dbpath().is_none() {
        skip("not an rpm image with a system database");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let store = crate::store::TrustStore::open(&dir.path().join("trust")).unwrap();
    let table = crate::testutil::table_for(dir.path(), &store);
    let dirs = RpmDirs::under(dir.path());
    // The guard needs root-owned objects and a calibrated table for every
    // filesystem of the closure; where the image cannot give that (the
    // fixture table holds only the temporary directory's filesystem), the
    // fail-safe result is no rpm signed origin at all, which is not what
    // this test measures.
    let guard = match RpmGuard::system(&store, &table, &dirs.home, false, None) {
        Ok(guard) => guard,
        Err(e) => {
            skip(&format!("no rpm guard: {e}"));
            return;
        }
    };
    let (keyring, system) = build_private_keyring(&guard, &dirs.keyring, &|_| false).unwrap();
    let view = KeyringView {
        private: keyring.fingerprints,
        system,
    };
    let (pkgs, holds) = installed_system(&guard, &view, &|_| false);
    assert_ne!(pkgs, Vec::<InstalledPackage>::new());
    if holds {
        // The distribution's own packages verify against its repository key.
        for name in ["rpm", "bash", "glibc"] {
            let pkg = pkgs.iter().find(|p| p.name == name);
            assert!(pkg.is_some_and(|p| p.signed_origin), "{name} not signed under KC-19");
        }
    } else {
        assert!(pkgs.iter().all(|p| !p.signed_origin));
    }
    // A governed database gives no package a signed origin.
    let (pkgs, _) = installed_system(&guard, &view, &|_| true);
    assert!(pkgs.iter().all(|p| !p.signed_origin));
}
