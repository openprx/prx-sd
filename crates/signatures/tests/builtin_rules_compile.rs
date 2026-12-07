//! Every built-in YARA rule file under `signatures-db/yara` must compile with
//! YARA-X, on its own and through the product loader, with no errors and no
//! warnings. Files are found by walking the directory, so a new rule file is
//! covered without touching this test.

#![allow(clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};

use prx_sd_signatures::YaraEngine;
use walkdir::WalkDir;

fn builtin_yara_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../signatures-db/yara")
}

fn builtin_rule_files() -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = WalkDir::new(builtin_yara_dir())
        .into_iter()
        .map(|e| e.expect("walk signatures-db/yara"))
        .filter(|e| e.file_type().is_file())
        .map(walkdir::DirEntry::into_path)
        .filter(|p| matches!(p.extension().and_then(|e| e.to_str()), Some("yar" | "yara" | "rule")))
        .collect();
    files.sort();
    files
}

#[test]
fn builtin_rule_directory_is_not_empty() {
    assert!(
        builtin_rule_files().len() >= 12,
        "expected at least 12 rule files under {}",
        builtin_yara_dir().display()
    );
}

#[test]
fn every_builtin_rule_file_compiles_on_its_own() {
    let mut failures = Vec::new();
    for path in builtin_rule_files() {
        let source = std::fs::read_to_string(&path).expect("read rule file");
        let mut compiler = yara_x::Compiler::new();
        if let Err(e) = compiler.add_source(source.as_str()) {
            failures.push(format!("{}: {e}", path.display()));
            continue;
        }
        // Every warning fails, slow_pattern included: patterns are searched
        // before conditions are evaluated, so a pattern without a good atom
        // costs scan time on every file whatever the condition says.
        for w in compiler.warnings() {
            failures.push(format!("{}: warning: {w}", path.display()));
        }
        let rules = compiler.build();
        if rules.iter().len() == 0 {
            failures.push(format!("{}: no rules", path.display()));
        }
    }
    assert!(
        failures.is_empty(),
        "{} built-in rule file problem(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// A copy of the built-in rule tree in a fresh temporary directory owned by
/// the test, every directory mode 0700 and every file 0644 on Unix. The loader reads only rule
/// directories it trusts: owned by root or the effective user, not writable
/// by group or others, on a file system whose ownership is believed (not
/// FUSE, which includes virtiofs shares, and not `nosuid`). A source
/// checkout need not be one, for example on the virtiofs share of a
/// container or virtual machine, so the loader is given this copy.
fn private_copy(files: &[PathBuf]) -> tempfile::TempDir {
    let source = builtin_yara_dir();
    let copy = tempfile::tempdir().expect("temporary directory");
    for file in files {
        let rel = file.strip_prefix(&source).expect("rule file below signatures-db/yara");
        let target = copy.path().join(rel);
        if let Some(parent) = target.parent() {
            let mut builder = std::fs::DirBuilder::new();
            builder.recursive(true);
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
            builder.create(parent).expect("create directory of the copy");
        }
        std::fs::copy(file, &target).expect("copy rule file");
        // Mode 0644 whatever the checkout's umask gave the source: the
        // loader does not load a rule file writable by group or others.
        #[cfg(unix)]
        std::fs::set_permissions(&target, std::os::unix::fs::PermissionsExt::from_mode(0o644))
            .expect("set mode of the copy");
    }
    copy
}

#[test]
fn product_loader_compiles_every_builtin_rule_file() {
    let files = builtin_rule_files();
    let copy = private_copy(&files);
    let engine = YaraEngine::load_rules(copy.path()).expect("load built-in rules");
    let report = engine.load_report();
    assert_eq!(
        (
            report.untrusted_dirs_skipped,
            report.symlinks_skipped,
            report.failed_count
        ),
        (0, 0, 0),
        "the loader skipped or failed built-in rule files in {}: {report:?}",
        copy.path().display()
    );
    assert_eq!(
        engine.rule_count(),
        files.len(),
        "YaraEngine::load_rules skipped {} of {} built-in rule files",
        files.len().saturating_sub(engine.rule_count()),
        files.len()
    );
}

#[path = "support/rule_source.rs"]
#[allow(dead_code)]
mod rule_source;

/// Every repetition in a built-in regex is bounded. YARA-X verifies a regex
/// from its atom; an unbounded `*`, `+` or `{n,}` next to the atom can run
/// across every earlier copy of the atom, which makes a crafted file cost
/// quadratic time.
#[test]
fn builtin_regexes_have_no_unbounded_repetition() {
    let mut found = Vec::new();
    let mut regexes = 0usize;
    for path in builtin_rule_files() {
        let source = std::fs::read_to_string(&path).expect("read rule file");
        for rule in rule_source::parse_rules(&source) {
            for p in rule.patterns.iter().filter(|p| p.kind == rule_source::Kind::Regex) {
                regexes += 1;
                for at in rule_source::unbounded_quantifiers(&p.body) {
                    found.push(format!("{} {} ${}: ...{at}", path.display(), rule.name, p.id));
                }
            }
        }
    }
    assert!(regexes >= 40, "the reader found only {regexes} regexes");
    assert!(found.is_empty(), "unbounded repetition in:\n{}", found.join("\n"));
}

/// Every `$prefix*` set selects only what its name promises: identifiers
/// whose remainder after the prefix is digits (or nothing), unless the
/// prefix ends in `_`, which marks a deliberate family (`$act_*`).
/// `$lib*` selecting `$libc1` is the mistake this catches.
#[test]
fn wildcard_sets_select_only_numbered_members() {
    let mut wrong = Vec::new();
    let mut sets = 0usize;
    for path in builtin_rule_files() {
        let source = std::fs::read_to_string(&path).expect("read rule file");
        for rule in rule_source::parse_rules(&source) {
            for prefix in rule_source::wildcard_prefixes(&rule.condition) {
                sets += 1;
                if prefix.ends_with('_') {
                    continue;
                }
                for p in rule.patterns.iter().filter(|p| p.id.starts_with(&prefix)) {
                    let rest = p.id.get(prefix.len()..).unwrap_or_default();
                    if !rest.chars().all(|c| c.is_ascii_digit()) {
                        wrong.push(format!(
                            "{} {}: ${prefix}* selects ${}",
                            path.display(),
                            rule.name,
                            p.id
                        ));
                    }
                }
            }
        }
    }
    assert!(sets >= 100, "the reader found only {sets} wildcard sets");
    assert!(
        wrong.is_empty(),
        "wildcard sets select unintended patterns:\n{}",
        wrong.join("\n")
    );
}

#[test]
fn wildcard_guard_catches_a_prefix_collision() {
    let source = "rule t\n{\n    strings:\n        $lib1 = \"a\"\n        $libc1 = \"b\"\n    condition:\n        1 of ($lib*)\n}\n";
    let rules = rule_source::parse_rules(source);
    let rule = rules.first().expect("one rule");
    assert_eq!(rule_source::wildcard_prefixes(&rule.condition), vec!["lib".to_string()]);
    assert_eq!(rule.patterns.len(), 2);
    let selected: Vec<&str> = rule
        .patterns
        .iter()
        .map(|p| p.id.as_str())
        .filter(|id| id.starts_with("lib"))
        .collect();
    assert_eq!(selected, vec!["lib1", "libc1"]);
}

#[test]
fn unbounded_quantifier_check_sees_through_classes_and_escapes() {
    assert_eq!(
        rule_source::unbounded_quantifiers(r"a[+*]{0,4}\+\*b{1,2}"),
        Vec::<String>::new()
    );
    assert_eq!(rule_source::unbounded_quantifiers(r"a\s*b").len(), 1);
    assert_eq!(rule_source::unbounded_quantifiers(r"(x[^\n]+)").len(), 1);
    assert_eq!(rule_source::unbounded_quantifiers(r"a{3,}").len(), 1);
    assert_eq!(
        rule_source::regex_literals(r"curl\s.{0,40}--upload-file", 3),
        vec![b"curl".to_vec(), b"--upload-file".to_vec()]
    );
    assert_eq!(
        rule_source::regex_literals(r"\/release_agent\b", 3),
        vec![b"/release_agent".to_vec()]
    );
    assert_eq!(
        rule_source::regex_literals(r"python[0-9.]{0,4}x", 3),
        vec![b"python".to_vec()]
    );
    assert_eq!(rule_source::regex_literals(r"abcd?e", 3), vec![b"abc".to_vec()]);
}

/// The tier a rule belongs to (P008 batch 1 rule specification, section 2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Tier {
    /// Native format plus family-unique strings, tool-unique byte sequences,
    /// a named family or tool, or the EICAR test string: may ship high or
    /// critical.
    HighConfidence,
    /// A technique pattern in text or a generic API or string combination:
    /// ships at medium at most.
    ScriptHeuristic,
    /// Packers: informational.
    Informational,
    /// Potentially unwanted applications.
    Pua,
    /// A modified packer stub: an evasion signal.
    EvasionSignal,
}

/// Section 3 of `docs/plans/P008-1-rule-specification.md` (workspace):
/// file, rule, shipped `severity` meta, tier. Every built-in rule is listed;
/// a rule added, removed or re-rated changes this table and the
/// specification together.
const SEVERITY_TABLE: &[(&str, &str, &str, Tier)] = &[
    ("test/eicar.yar", "EICAR_Test_File", "test", Tier::HighConfidence),
    (
        "test/eicar.yar",
        "EICAR_Test_File_Anywhere",
        "test",
        Tier::HighConfidence,
    ),
    (
        "packer/common_packers.yar",
        "ASPack_Packed",
        "info",
        Tier::Informational,
    ),
    (
        "packer/common_packers.yar",
        "PECompact_Packed",
        "info",
        Tier::Informational,
    ),
    (
        "packer/common_packers.yar",
        "MPRESS_Packed",
        "info",
        Tier::Informational,
    ),
    (
        "packer/common_packers.yar",
        "Themida_Packed",
        "info",
        Tier::Informational,
    ),
    (
        "packer/common_packers.yar",
        "VMProtect_Packed",
        "info",
        Tier::Informational,
    ),
    (
        "packer/common_packers.yar",
        "Enigma_Protector",
        "info",
        Tier::Informational,
    ),
    (
        "malware/ransomware.yar",
        "Ransomware_Generic_Strings",
        "high",
        Tier::HighConfidence,
    ),
    (
        "malware/ransomware.yar",
        "Ransomware_Note_Text",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/ransomware.yar",
        "Ransomware_File_Encryption_Pattern",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/linux_malware.yar",
        "Linux_Mirai_Botnet",
        "critical",
        Tier::HighConfidence,
    ),
    (
        "malware/linux_malware.yar",
        "Linux_XorDDoS",
        "critical",
        Tier::HighConfidence,
    ),
    (
        "malware/linux_malware.yar",
        "Linux_Tsunami_Backdoor",
        "critical",
        Tier::HighConfidence,
    ),
    (
        "malware/linux_malware.yar",
        "Linux_Rootkit_Generic",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/linux_malware.yar",
        "Linux_Privilege_Escalation",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/linux_malware.yar",
        "Linux_CryptoMiner_XMRig",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/linux_malware.yar",
        "Linux_Reverse_Shell",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/linux_malware.yar",
        "Linux_Webshell_PHP",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/linux_malware.yar",
        "Linux_SSH_Backdoor",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/linux_malware.yar",
        "Linux_Persistence_Cron",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/linux_malware.yar",
        "Linux_Persistence_SystemD",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/linux_malware.yar",
        "Linux_Log_Cleaner",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/linux_malware.yar",
        "Linux_ELF_Packed_UPX",
        "info",
        Tier::Informational,
    ),
    (
        "malware/cross_platform.yar",
        "XPlat_Cobalt_Strike_Payload",
        "critical",
        Tier::HighConfidence,
    ),
    (
        "malware/cross_platform.yar",
        "XPlat_Metasploit_Shellcode",
        "critical",
        Tier::HighConfidence,
    ),
    (
        "malware/cross_platform.yar",
        "XPlat_Webshell_Generic",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/cross_platform.yar",
        "XPlat_Credential_Harvester",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/cross_platform.yar",
        "XPlat_Container_Escape",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/cross_platform.yar",
        "XPlat_Base64_Payload",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/cross_platform.yar",
        "XPlat_Data_Exfiltration",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/linux_trojan.yar",
        "Linux_Trojan_Meterpreter",
        "critical",
        Tier::HighConfidence,
    ),
    (
        "malware/linux_trojan.yar",
        "Linux_Trojan_Cobalt_Strike_Beacon",
        "critical",
        Tier::HighConfidence,
    ),
    (
        "malware/linux_trojan.yar",
        "Linux_Trojan_BPFDoor",
        "critical",
        Tier::HighConfidence,
    ),
    (
        "malware/linux_trojan.yar",
        "Linux_Trojan_Symbiote",
        "critical",
        Tier::HighConfidence,
    ),
    (
        "malware/linux_trojan.yar",
        "Linux_Trojan_RotaJakiro",
        "critical",
        Tier::HighConfidence,
    ),
    (
        "malware/linux_trojan.yar",
        "Linux_Trojan_Doki",
        "critical",
        Tier::HighConfidence,
    ),
    (
        "malware/linux_trojan.yar",
        "Linux_Trojan_Kinsing",
        "high",
        Tier::HighConfidence,
    ),
    (
        "malware/macos_malware.yar",
        "macOS_XCSSET",
        "critical",
        Tier::HighConfidence,
    ),
    (
        "malware/macos_malware.yar",
        "macOS_Silver_Sparrow",
        "critical",
        Tier::HighConfidence,
    ),
    (
        "malware/macos_malware.yar",
        "macOS_Shlayer_Adware",
        "high",
        Tier::HighConfidence,
    ),
    (
        "malware/macos_malware.yar",
        "macOS_Keychain_Theft",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/macos_malware.yar",
        "macOS_Camera_Mic_Spy",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/macos_malware.yar",
        "macOS_Dylib_Injection",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/macos_malware.yar",
        "macOS_Ransomware",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/macos_malware.yar",
        "macOS_Backdoor_OSX",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/macos_malware.yar",
        "macOS_LaunchAgent_Persistence",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/macos_malware.yar",
        "macOS_AppleScript_Dropper",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/macos_malware.yar",
        "macOS_Gatekeeper_Bypass",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/macos_malware.yar",
        "macOS_MachO_Suspicious",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/backdoor.yar",
        "Backdoor_Reverse_Shell",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/backdoor.yar",
        "Backdoor_Persistence_Registry",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/backdoor.yar",
        "Backdoor_C2_Communication",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/trojan.yar",
        "Trojan_Process_Injection",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/trojan.yar",
        "Trojan_Keylogger_Indicators",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/trojan.yar",
        "Trojan_Downloader_Generic",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/worm.yar",
        "Worm_Network_Propagation",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/worm.yar",
        "Worm_USB_Propagation",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "malware/worm.yar",
        "Worm_Email_Spreader",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "pua/potentially_unwanted.yar",
        "PUA_HackTool_Mimikatz",
        "high",
        Tier::HighConfidence,
    ),
    (
        "pua/potentially_unwanted.yar",
        "PUA_Cryptocurrency_Miner",
        "medium",
        Tier::ScriptHeuristic,
    ),
    (
        "pua/potentially_unwanted.yar",
        "PUA_Remote_Admin_Tool",
        "low",
        Tier::Pua,
    ),
    ("pua/potentially_unwanted.yar", "PUA_Adware_Generic", "low", Tier::Pua),
    ("packer/upx.yar", "UPX_Packed", "info", Tier::Informational),
    ("packer/upx.yar", "UPX_Modified", "low", Tier::EvasionSignal),
];

#[test]
fn builtin_rule_severities_match_specification() {
    let mut found = std::collections::BTreeMap::new();
    for path in builtin_rule_files() {
        let rel = path
            .strip_prefix(rule_source::builtin_yara_dir())
            .expect("rule file under signatures-db/yara")
            .to_string_lossy()
            .replace('\\', "/");
        let source = std::fs::read_to_string(&path).expect("read rule file");
        for rule in rule_source::parse_rules(&source) {
            found.insert((rel.clone(), rule.name), rule.severity);
        }
    }
    let mut problems = Vec::new();
    for (file, rule, severity, _) in SEVERITY_TABLE {
        match found.remove(&((*file).to_string(), (*rule).to_string())) {
            None => problems.push(format!("{file} {rule}: in the table, not in the files")),
            Some(actual) if actual.as_deref() != Some(*severity) => {
                problems.push(format!("{file} {rule}: severity {actual:?}, table says {severity:?}"));
            }
            Some(_) => {}
        }
    }
    for ((file, rule), _) in found {
        problems.push(format!("{file} {rule}: in the files, not in the table"));
    }
    assert!(problems.is_empty(), "severity table mismatch:\n{}", problems.join("\n"));
}

#[test]
fn script_heuristic_rules_ship_at_medium_or_lower() {
    let too_high: Vec<String> = SEVERITY_TABLE
        .iter()
        .filter(|(_, _, severity, tier)| {
            *tier != Tier::HighConfidence && matches!(*severity, "high" | "critical" | "test")
        })
        .map(|(file, rule, severity, _)| format!("{file} {rule}: {severity}"))
        .collect();
    assert!(
        too_high.is_empty(),
        "only high-confidence rules may ship high or critical:\n{}",
        too_high.join("\n")
    );
    assert!(
        SEVERITY_TABLE.len() >= 65,
        "the table lists only {} rules",
        SEVERITY_TABLE.len()
    );
}

/// A shell command is one line: no built-in regex may use the dot-all
/// modifier, so no window can span a line break through `.`.
#[test]
fn no_regex_uses_dot_all() {
    let mut found = Vec::new();
    for path in builtin_rule_files() {
        let source = std::fs::read_to_string(&path).expect("read rule file");
        for rule in rule_source::parse_rules(&source) {
            for p in rule.patterns.iter().filter(|p| p.kind == rule_source::Kind::Regex) {
                if p.flags.contains('s') {
                    found.push(format!("{} {} ${}: /{}", path.display(), rule.name, p.id, p.flags));
                }
            }
        }
    }
    assert!(
        found.is_empty(),
        "regexes with the dot-all modifier:\n{}",
        found.join("\n")
    );
}

#[test]
fn dot_all_reader_sees_regex_flags() {
    let source = "rule t\n{\n    meta:\n        severity = \"medium\"\n    strings:\n        $a = /a.{0,4}b/is nocase\n        $b = /a/ nocase\n    condition:\n        any of them\n}\n";
    let rules = rule_source::parse_rules(source);
    let rule = rules.first().expect("one rule");
    assert_eq!(rule.severity.as_deref(), Some("medium"));
    let flags: Vec<&str> = rule.patterns.iter().map(|p| p.flags.as_str()).collect();
    assert_eq!(flags, vec!["is", ""]);
}
