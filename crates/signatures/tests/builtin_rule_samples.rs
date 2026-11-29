//! Positive and negative samples for the built-in YARA rules repaired so that
//! `signatures-db/yara` compiles with YARA-X.
//!
//! Every sample is synthetic: it is assembled at run time from the rule's own
//! strings. In this file each indicator is written with a `^` inside it, which
//! `part` strips, so this source file itself matches no rule (checked by
//! `this_source_file_matches_no_rule`).

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use walkdir::WalkDir;

#[derive(Clone, Copy)]
enum Header {
    Text,
    Elf,
    Pe,
    MachO,
}

/// A buffer built from `parts` that `rule` must match. With `singles`, each
/// part alone (behind the same header) must not match `rule`.
struct Positive {
    rule: &'static str,
    header: Header,
    parts: &'static [&'static str],
    singles: bool,
}

/// A buffer built from `parts` that `rule` must not match: the shapes of the
/// system binaries the repaired rules used to fire on, and the near misses of
/// tightened branches.
struct Negative {
    rule: &'static str,
    header: Header,
    parts: &'static [&'static str],
}

const fn pos(rule: &'static str, header: Header, parts: &'static [&'static str]) -> Positive {
    Positive {
        rule,
        header,
        parts,
        singles: true,
    }
}

const fn pos_single(rule: &'static str, header: Header, parts: &'static [&'static str]) -> Positive {
    Positive {
        rule,
        header,
        parts,
        singles: false,
    }
}

const fn neg(rule: &'static str, header: Header, parts: &'static [&'static str]) -> Negative {
    Negative { rule, header, parts }
}

/// A run of base64 alphabet longer than the 200 characters
/// `XPlat_Base64_Payload` looks for; expanded from this marker by `part`.
const LONG_B64: &str = "<long-b64>";

const POSITIVES: &[Positive] = &[
    // backdoor.yar
    pos(
        "Backdoor_Reverse_Shell",
        Header::Text,
        &["WSASo^cketA", "cmd.e^xe", "CreatePro^cessA"],
    ),
    pos(
        "Backdoor_C2_Communication",
        Header::Text,
        &["InternetO^penA", "HttpSendRe^questA", "Sle^ep", "bea^con"],
    ),
    // cross_platform.yar
    pos(
        "XPlat_Cobalt_Strike_Payload",
        Header::Text,
        &["Reflective^Loader", r"\\.\pi^pe\msagent_"],
    ),
    pos_single("XPlat_Cobalt_Strike_Payload", Header::Text, &["./.^/./,"]),
    pos_single("XPlat_Cobalt_Strike_Payload", Header::Text, &["ihih^ikih"]),
    pos("XPlat_Metasploit_Shellcode", Header::Text, &["metas^ploit", "sta^ger"]),
    pos(
        "XPlat_Webshell_Generic",
        Header::Text,
        &["Runtime.getRun^time().exec(", "request.getPara^meter"],
    ),
    pos_single("XPlat_Webshell_Generic", Header::Text, &["@ev^al("]),
    pos(
        "XPlat_Base64_Payload",
        Header::Text,
        &[LONG_B64, "base64_de^code", "ev^al("],
    ),
    pos("XPlat_Base64_Payload", Header::Text, &["base64 ^-d", "| ba^sh"]),
    pos(
        "XPlat_Credential_Harvester",
        Header::Text,
        &["/etc/sha^dow", "/etc/pas^swd", ".s^sh/id_rsa"],
    ),
    pos(
        "XPlat_Credential_Harvester",
        Header::Text,
        &[".s^sh/id_rsa", ".s^sh/id_ed25519", ".s^sh/known_hosts", ".kube/con^fig"],
    ),
    pos(
        "XPlat_Credential_Harvester",
        Header::Text,
        &["Firefox/Pro^files", "logins.^json"],
    ),
    pos(
        "XPlat_Data_Exfiltration",
        Header::Text,
        &["nsloo^kup", "base^64", "/etc/sha^dow"],
    ),
    pos(
        "XPlat_Container_Escape",
        Header::Text,
        &[
            "serviceaccount/to^ken",
            "kubernetes.io/service^account",
            "169.254.^169.254",
            "nsenter ^-t 1",
        ],
    ),
    pos(
        "XPlat_Container_Escape",
        Header::Text,
        &["/var/run/docker.^sock", "--privi^leged"],
    ),
    // linux_malware.yar
    pos(
        "Linux_Tsunami_Backdoor",
        Header::Elf,
        &["PRIV^MSG", "JOIN ^#", "NICK^ ", "U^DP", "TSUN^AMI", "GETSP^OOFS"],
    ),
    pos(
        "Linux_Privilege_Escalation",
        Header::Elf,
        &["overl^ayfs", "commit_^creds"],
    ),
    pos("Linux_Privilege_Escalation", Header::Elf, &["dirty^pipe", "setuid^(0)"]),
    pos(
        "Linux_Rootkit_Generic",
        Header::Elf,
        &["LD_PRE^LOAD", "getden^ts64", "readd^ir"],
    ),
    pos_single("Linux_Webshell_PHP", Header::Text, &["$default_action = 'Files^Man';"]),
    pos_single("Linux_Webshell_PHP", Header::Text, &["<title>W^SO 2.5</title>"]),
    pos(
        "Linux_Log_Cleaner",
        Header::Text,
        &[
            "/var/log/w^tmp",
            "/var/log/last^log",
            "/var/log/b^tmp",
            "rm -rf /var/l^og/",
        ],
    ),
    pos(
        "Linux_Persistence_SystemD",
        Header::Text,
        &["/etc/systemd/sys^tem/", "ExecSt^art=", "/dev/s^hm/"],
    ),
    // linux_trojan.yar
    pos(
        "Linux_Trojan_Cobalt_Strike_Beacon",
        Header::Text,
        &["BeaconData^Parse", "BeaconData^Int", "spawnto^_x64"],
    ),
    pos(
        "Linux_Trojan_Cobalt_Strike_Beacon",
        Header::Text,
        &["ihi^hik", "BeaconData^Parse"],
    ),
    pos(
        "Linux_Trojan_RotaJakiro",
        Header::Elf,
        &["/tmp/.X11-^unix/", "/bin/systemd-^daemon", "compress_^data"],
    ),
    pos(
        "Linux_Trojan_Doki",
        Header::Elf,
        &["docker.^sock", "nsen^ter", "dogechain.^info"],
    ),
    pos("Linux_Trojan_Kinsing", Header::Text, &["kdevtm^pfsi", "mass^can"]),
    // macos_malware.yar
    pos(
        "macOS_Shlayer_Adware",
        Header::Text,
        &["hdiutil a^ttach", "DMGIns^taller", "playerdown^load"],
    ),
    pos(
        "macOS_Silver_Sparrow",
        Header::Text,
        &["api.specialattri^butes.com", "init_v^erx", "LaunchA^gents"],
    ),
    pos(
        "macOS_Backdoor_OSX",
        Header::MachO,
        &["NST^ask", "/bin/sh ^-c", "NSURLCon^nection"],
    ),
    pos(
        "macOS_LaunchAgent_Persistence",
        Header::Text,
        &[
            "/Library/Launch^Agents",
            "RunAt^Load",
            "ProgramArgu^ments",
            "cu^rl ",
            "launchctl l^oad",
        ],
    ),
    pos(
        "macOS_LaunchAgent_Persistence",
        Header::Text,
        &[
            "/Library/Launch^Agents",
            "ProgramArgu^ments",
            "La^bel",
            "pyt^hon",
            "bas^e64",
        ],
    ),
    pos(
        "macOS_Keychain_Theft",
        Header::Text,
        &["security dump-key^chain", "login.keychain^-db"],
    ),
    pos(
        "macOS_Keychain_Theft",
        Header::Text,
        &["SecKeychain^Open", "SecItemCopy^Matching", "security ex^port"],
    ),
    pos(
        "macOS_AppleScript_Dropper",
        Header::Text,
        &["osascr^ipt -e", "do shell ^script", "with administrator ^privileges"],
    ),
    pos(
        "macOS_Dylib_Injection",
        Header::Text,
        &["DYLD_INSERT_LI^BRARIES", "NSCreateObjectFileImage^FromMemory"],
    ),
    pos(
        "macOS_Dylib_Injection",
        Header::Text,
        &[
            "@rp^ath",
            "method_exchange^Implementations",
            "class_replace^Method",
            "NSLink^Module",
        ],
    ),
    pos(
        "macOS_Dylib_Injection",
        Header::Text,
        &["DYLD_LIBRARY^_PATH", "DYLD_FRAMEWORK^_PATH", "dlo^pen"],
    ),
    pos(
        "macOS_Gatekeeper_Bypass",
        Header::Text,
        &[
            "com.apple.quar^antine",
            "removex^attr",
            "defaults write com.apple.Launch^Services",
        ],
    ),
    pos_single(
        "macOS_Gatekeeper_Bypass",
        Header::Text,
        &["xattr -d com.apple.quar^antine"],
    ),
    pos("macOS_MachO_Suspicious", Header::MachO, &["UP^X!", "ptr^ace"]),
    // ransomware.yar
    pos(
        "Ransomware_Generic_Strings",
        Header::Text,
        &["Your files have been ^encrypted", "CryptEn^crypt"],
    ),
    pos(
        "Ransomware_File_Encryption_Pattern",
        Header::Pe,
        &["CryptEn^crypt", "FindFirst^FileW", "FindNext^FileW", "Write^File"],
    ),
    // trojan.yar
    pos(
        "Trojan_Process_Injection",
        Header::Text,
        &["VirtualProt^ectEx", "WriteProcess^Memory", "CreateRemote^Thread"],
    ),
    // worm.yar
    pos(
        "Worm_USB_Propagation",
        Header::Text,
        &["autorun^.inf", "DRIVE_REMO^VABLE", "CopyFi^leA"],
    ),
    pos(
        "Worm_Email_Spreader",
        Header::Text,
        &["MAIL F^ROM:", "RCPT ^TO:", "GetAddress^Book"],
    ),
    // upx.yar
    pos("UPX_Packed", Header::Pe, &["UP^X1", "UP^X2"]),
];

const NEGATIVES: &[Negative] = &[
    // XPlat_Base64_Payload: decode and exec names without a payload blob (vim),
    // and a native executable that carries a blob (rustup).
    neg(
        "XPlat_Base64_Payload",
        Header::Text,
        &["base64_de^code", "syst^em(", "Funct^ion("],
    ),
    neg(
        "XPlat_Base64_Payload",
        Header::Elf,
        &[LONG_B64, "base64_de^code", "ex^ec("],
    ),
    neg(
        "XPlat_Base64_Payload",
        Header::MachO,
        &[LONG_B64, "base64_de^code", "ev^al("],
    ),
    // XPlat_Credential_Harvester: passwd(1), ssh(1), NSS and XProtect.
    neg(
        "XPlat_Credential_Harvester",
        Header::Elf,
        &["/etc/sha^dow", "/etc/pas^swd"],
    ),
    neg(
        "XPlat_Credential_Harvester",
        Header::MachO,
        &[
            ".s^sh/id_rsa",
            ".s^sh/id_ed25519",
            ".s^sh/id_ecdsa",
            ".s^sh/known_hosts",
        ],
    ),
    neg(
        "XPlat_Credential_Harvester",
        Header::MachO,
        &["logins.^json", "key4.^db", "cert9.^db"],
    ),
    // XPlat_Data_Exfiltration: the DNS lookup tool.
    neg(
        "XPlat_Data_Exfiltration",
        Header::MachO,
        &["nsloo^kup", "base^64", "credent^ials"],
    ),
    // XPlat_Container_Escape: containerd and docker-buildx.
    neg(
        "XPlat_Container_Escape",
        Header::Elf,
        &[
            "/var/run/docker.^sock",
            "/run/containerd/containerd.^sock",
            "cap_sys_^admin",
            "securityCon^text",
            "kube^let",
            "serviceaccount/to^ken",
            "kubernetes.io/service^account",
            "169.254.^169.254",
        ],
    ),
    // Linux_Privilege_Escalation: runc, ctr, bwrap, fuse-overlayfs.
    neg(
        "Linux_Privilege_Escalation",
        Header::Elf,
        &["/proc/sys/ker^nel/", "/proc/kall^syms", "overl^ayfs", "memfd_^create"],
    ),
    // Linux_Rootkit_Generic: gpgconf.
    neg(
        "Linux_Rootkit_Generic",
        Header::Elf,
        &["/proc/self/^exe", "LD_PRE^LOAD", "__libc_start^_main", "readd^ir"],
    ),
    // Linux_Webshell_PHP: Chromium locale pack, bluetoothd.
    neg(
        "Linux_Webshell_PHP",
        Header::Text,
        &["do Windo^wsO teu", "InitLeProfi^lesManagerWithOp"],
    ),
    // Linux_Log_Cleaner: lslogins.
    neg(
        "Linux_Log_Cleaner",
        Header::Elf,
        &["/var/log/w^tmp", "/var/log/last^log", "/var/log/b^tmp", "trun^cate "],
    ),
    // macOS_LaunchAgent_Persistence: git.
    neg(
        "macOS_LaunchAgent_Persistence",
        Header::MachO,
        &[
            "~/Library/Launch^Agents",
            "ProgramArgu^ments",
            "La^bel",
            "pyt^hon",
            "bas^e64",
        ],
    ),
    // macOS_Keychain_Theft: security(1), codesign, ldap tools, sc_auth.
    neg(
        "macOS_Keychain_Theft",
        Header::MachO,
        &[
            "SecKeychain^CopyDefault",
            "SecKeychainItem^CopyContent",
            "SecItemCopy^Matching",
            "SecKeychain^Open",
        ],
    ),
    neg("macOS_Keychain_Theft", Header::Text, &["security dump-key^chain"]),
    // macOS_Dylib_Injection: launchctl, leaks, debugserver, TV.app.
    neg(
        "macOS_Dylib_Injection",
        Header::MachO,
        &["DYLD_INSERT_LI^BRARIES", "DYLD_LIBRARY^_PATH"],
    ),
    neg(
        "macOS_Dylib_Injection",
        Header::MachO,
        &["DYLD_INSERT_LI^BRARIES", "dl^sym", "objc_msg^Send"],
    ),
    neg(
        "macOS_Dylib_Injection",
        Header::MachO,
        &[
            "@executable^_path",
            "dlo^pen",
            "dl^sym",
            "method_exchange^Implementations",
            "class_replace^Method",
            "objc_msg^Send",
        ],
    ),
    // macOS_Gatekeeper_Bypass: Freeform TSUtility.
    neg(
        "macOS_Gatekeeper_Bypass",
        Header::MachO,
        &["com.apple.quar^antine", "removex^attr"],
    ),
    // Ransomware_File_Encryption_Pattern: file APIs alone, and no PE header.
    neg(
        "Ransomware_File_Encryption_Pattern",
        Header::Pe,
        &[
            "FindFirst^FileW",
            "FindNext^FileW",
            "MoveFile^ExW",
            "DeleteF^ileW",
            "Write^File",
        ],
    ),
    neg(
        "Ransomware_File_Encryption_Pattern",
        Header::Text,
        &["CryptEn^crypt", "FindFirst^FileW", "FindNext^FileW", "Write^File"],
    ),
    // Worm_Email_Spreader: perlbug.
    neg(
        "Worm_Email_Spreader",
        Header::Text,
        &["MAIL F^ROM:", "RCPT ^TO:", "Content-Disposition: atta^chment"],
    ),
];

fn builtin_yara_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../signatures-db/yara")
}

/// All built-in rule files in one rule set, one namespace per file, as
/// `YaraEngine::load_rules` builds it.
fn builtin_rules() -> yara_x::Rules {
    let mut compiler = yara_x::Compiler::new();
    let mut files: Vec<PathBuf> = WalkDir::new(builtin_yara_dir())
        .into_iter()
        .map(|e| e.expect("walk signatures-db/yara"))
        .filter(|e| e.file_type().is_file())
        .map(walkdir::DirEntry::into_path)
        .filter(|p| matches!(p.extension().and_then(|e| e.to_str()), Some("yar" | "yara" | "rule")))
        .collect();
    files.sort();
    for path in files {
        let source = std::fs::read_to_string(&path).expect("read rule file");
        let namespace = path.file_stem().and_then(|s| s.to_str()).expect("file stem");
        compiler.new_namespace(namespace);
        compiler
            .add_source(source.as_str())
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    }
    compiler.build()
}

fn matching_rules(rules: &yara_x::Rules, data: &[u8]) -> BTreeSet<String> {
    let mut scanner = yara_x::Scanner::new(rules);
    let results = scanner.scan(data).expect("scan");
    results.matching_rules().map(|r| r.identifier().to_string()).collect()
}

fn part(s: &str) -> Vec<u8> {
    if s == LONG_B64 {
        return "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0NTY3".repeat(8).into_bytes();
    }
    s.replace('^', "").into_bytes()
}

fn header_bytes(header: Header) -> Vec<u8> {
    match header {
        Header::Text => Vec::new(),
        Header::Elf => {
            // ELF64, little endian, current version, executable for x86-64.
            let mut h = vec![0x7F, b'E', b'L', b'F', 2, 1, 1, 0];
            h.resize(16, 0);
            h.extend_from_slice(&[2, 0, 0x3E, 0, 1, 0, 0, 0]);
            h.resize(64, 0);
            h
        }
        Header::Pe => {
            // DOS header with e_lfanew = 0x40, then the PE signature.
            let mut h = vec![b'M', b'Z'];
            h.resize(0x3C, 0);
            h.extend_from_slice(&[0x40, 0, 0, 0]);
            h.extend_from_slice(b"PE\0\0");
            h.extend_from_slice(&[0x64, 0x86]);
            h.resize(0x80, 0);
            h
        }
        Header::MachO => {
            // 64-bit Mach-O, little endian (0xFEEDFACF), arm64.
            let mut h = vec![0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0, 0, 0x01];
            h.resize(32, 0);
            h
        }
    }
}

fn build(header: Header, parts: &[&str]) -> Vec<u8> {
    let mut data = header_bytes(header);
    data.push(b'\n');
    for p in parts {
        data.extend_from_slice(&part(p));
        data.push(b'\n');
    }
    data
}

#[test]
fn repaired_rules_match_their_samples() {
    let rules = builtin_rules();
    let mut failures = Vec::new();
    for case in POSITIVES {
        let hits = matching_rules(&rules, &build(case.header, case.parts));
        if !hits.contains(case.rule) {
            failures.push(format!("{} did not match {:?}", case.rule, case.parts));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn repaired_rules_need_the_whole_combination() {
    let rules = builtin_rules();
    let mut failures = Vec::new();
    for case in POSITIVES.iter().filter(|c| c.singles) {
        for single in case.parts {
            let hits = matching_rules(&rules, &build(case.header, &[single]));
            if hits.contains(case.rule) {
                failures.push(format!("{} matched {single:?} alone", case.rule));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn repaired_rules_skip_system_binary_shapes() {
    let rules = builtin_rules();
    let mut failures = Vec::new();
    for case in NEGATIVES {
        let hits = matching_rules(&rules, &build(case.header, case.parts));
        if hits.contains(case.rule) {
            failures.push(format!("{} matched {:?}", case.rule, case.parts));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn benign_buffers_match_no_builtin_rule() {
    let rules = builtin_rules();
    let english = b"The quick brown fox jumps over the lazy dog. This paragraph is plain English text \
written to check that ordinary prose does not trigger any detection rule at all.\n"
        .to_vec();
    let script = b"#!/bin/sh\nset -eu\ncd \"$(dirname \"$0\")\"\nmkdir -p build\nls -la build\n\
cp README.md build/\ngrep -n TODO src/*.c | wc -l\necho \"done\"\nexit 0\n"
        .to_vec();
    let json = br#"{"name": "example", "version": "1.2.3", "tags": ["a", "b"], "enabled": true}"#.to_vec();
    let buffers: [(&str, Vec<u8>); 6] = [
        ("english text", english),
        ("shell script", script),
        ("ELF header", header_bytes(Header::Elf)),
        ("PE header", header_bytes(Header::Pe)),
        ("Mach-O header", header_bytes(Header::MachO)),
        ("JSON document", json),
    ];
    let mut failures = Vec::new();
    for (name, data) in &buffers {
        let hits = matching_rules(&rules, data);
        if !hits.is_empty() {
            failures.push(format!("{name}: {hits:?}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn this_source_file_matches_no_rule() {
    let rules = builtin_rules();
    let source = std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/builtin_rule_samples.rs"))
        .expect("read this test file");
    let hits = matching_rules(&rules, &source);
    assert!(hits.is_empty(), "this file matches {hits:?}");
}
