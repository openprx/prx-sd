//! `sd shell-hook` (B0-L6, design 3.9): a warning before a pasted command
//! line runs code straight from the network.
//!
//! `sd shell-hook bash|zsh` prints a snippet for the shell's start-up file;
//! it calls `sd shell-hook check -- <line>` before each command line that
//! names a download tool or a URL. The check warns and never blocks: default
//! protection already runs such code governed, and the warning tells the
//! person before it starts.
//!
//! Recognised forms:
//!
//! - a download tool piped into an interpreter (`curl … | sh`, `wget -O- … | sudo bash`);
//! - a command substitution with a download tool given to an interpreter's
//!   `-c` or to `eval` (`bash -c "$(curl …)"`, `` eval `wget -qO- …` ``);
//! - a process substitution with a download tool given to an interpreter or
//!   to `source` / `.` (`bash <(curl …)`).

use std::path::Path;

/// Programs that fetch from the network.
const DOWNLOADERS: &[&str] = &[
    "curl", "wget", "fetch", "aria2c", "http", "https", "xh", "wget2", "curlie",
];

/// Programs that run code they are given.
const INTERPRETERS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "mksh", "fish", "busybox", "python", "python2", "python3", "perl", "ruby",
    "node", "nodejs", "php", "lua", "tclsh", "pwsh",
];

/// Prefixes that run the next word as the command.
const PREFIXES: &[&str] = &["sudo", "doas", "env", "exec", "command", "nohup", "time", "nice"];

/// Which shell the snippet is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shell {
    Bash,
    Zsh,
}

/// A finding of [`check_line`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// A download tool piped into an interpreter.
    PipedToInterpreter { interpreter: String },
    /// A command substitution with a download tool run as code.
    SubstitutionRun,
    /// A process substitution with a download tool run as code.
    ProcessSubstitutionRun,
}

/// The program a word names (its last path component).
fn program(word: &str) -> &str {
    let w = word.trim_matches(|c| c == '"' || c == '\'');
    Path::new(w).file_name().and_then(|n| n.to_str()).unwrap_or(w)
}

/// The command word of a simple command: the first word after assignments
/// and the prefixes in [`PREFIXES`] (and their options).
fn command_word(segment: &str) -> Option<&str> {
    let mut words = segment.split_whitespace().peekable();
    while let Some(w) = words.next() {
        if w.contains('=') && !w.starts_with('-') && !w.starts_with('=') {
            continue;
        }
        let p = program(w);
        if PREFIXES.contains(&p) {
            while words.peek().is_some_and(|n| n.starts_with('-')) {
                words.next();
            }
            continue;
        }
        return Some(p);
    }
    None
}

fn is_interpreter(p: &str) -> bool {
    INTERPRETERS.contains(&p) || p.starts_with("python3.") || p.starts_with("perl5")
}

fn names_downloader(text: &str) -> bool {
    text.split(|c: char| c.is_whitespace() || matches!(c, '|' | ';' | '&' | '(' | ')' | '`' | '"' | '\''))
        .any(|w| DOWNLOADERS.contains(&program(w)))
}

/// The pipeline stages of a line (split at `|`, not at `||`), over every
/// list element (`;`, `&&`, `||`, newlines).
fn pipelines(line: &str) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    let flat = line.replace("&&", "\n").replace("||", "\n").replace(';', "\n");
    for list in flat.lines() {
        let stages: Vec<String> = list.split('|').map(|s| s.trim().to_owned()).collect();
        if !stages.is_empty() {
            out.push(stages);
        }
    }
    out
}

/// Extracts the bodies of `open … )` constructs (`$(`, `<(`), nesting aware.
fn bodies<'a>(line: &'a str, open: &str) -> Vec<(usize, &'a str)> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(at) = line.get(from..).and_then(|rest| rest.find(open)) {
        let start = from + at + open.len();
        let mut depth = 1usize;
        let mut end = None;
        for (i, c) in line.get(start..).unwrap_or("").char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(start + i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let stop = end.unwrap_or(line.len());
        if let Some(body) = line.get(start..stop) {
            out.push((from + at, body));
        }
        from = stop.max(start);
    }
    out
}

/// The backtick bodies of a line.
fn backticks(line: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut parts = line.split('`');
    let mut at = 0;
    if let Some(first) = parts.next() {
        at += first.len() + 1;
    }
    while let Some(body) = parts.next() {
        out.push((at - 1, body));
        at += body.len() + 1;
        if let Some(outside) = parts.next() {
            at += outside.len() + 1;
        }
    }
    out
}

/// The text of the simple command that contains byte `at` of `line`.
fn command_around(line: &str, at: usize) -> &str {
    let before = line.get(..at).unwrap_or("");
    let start = before.rfind(['|', ';', '&', '\n']).map_or(0, |i| i + 1);
    line.get(start..at).unwrap_or("")
}

/// Whether the command before a substitution runs its text as code:
/// `eval`, `source`, `.`, or an interpreter (with `-c` for a command
/// substitution).
fn runs_as_code(prefix: &str, needs_c: bool) -> bool {
    let Some(cmd) = command_word(prefix) else {
        return false;
    };
    if needs_c {
        let short_c = |w: &str| w == "-c" || (w.starts_with('-') && !w.starts_with("--") && w.ends_with('c'));
        cmd == "eval" || (is_interpreter(cmd) && prefix.split_whitespace().any(short_c))
    } else {
        matches!(cmd, "source" | ".") || is_interpreter(cmd)
    }
}

/// Every finding for one command line.
pub fn check_line(line: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for stages in pipelines(line) {
        let mut fetched = false;
        for stage in &stages {
            let Some(cmd) = command_word(stage) else { continue };
            if fetched && is_interpreter(cmd) {
                out.push(Finding::PipedToInterpreter {
                    interpreter: cmd.to_owned(),
                });
                break;
            }
            if DOWNLOADERS.contains(&cmd) {
                fetched = true;
            }
        }
    }
    let subst = bodies(line, "$(")
        .into_iter()
        .chain(backticks(line))
        .any(|(at, body)| names_downloader(body) && runs_as_code(command_around(line, at), true));
    if subst {
        out.push(Finding::SubstitutionRun);
    }
    let procsub = bodies(line, "<(")
        .into_iter()
        .any(|(at, body)| names_downloader(body) && runs_as_code(command_around(line, at), false));
    if procsub {
        out.push(Finding::ProcessSubstitutionRun);
    }
    out
}

/// The host of the first URL on the line, for the warning.
fn first_host(line: &str) -> Option<String> {
    line.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')' | '`' | '|' | ';'))
        .filter(|w| w.contains("://"))
        .find_map(|w| prx_sd_trust::origin::host_of_url(w.as_bytes()))
        .map(|h| h.as_str().to_owned())
}

/// The warning for a line given a live [`prx_sd_sdk::ProtectionStatusNotice`],
/// or `None` when nothing was found (R2-05).
///
/// Only promises file protection when blocking enforcement is verified active;
/// stopped, detect-only, disconnected, untrusted, or unsupported states emit
/// an explicit risk warning without claiming files are protected.
pub fn warning_with_protection(line: &str, notice: &prx_sd_sdk::ProtectionStatusNotice) -> Option<String> {
    let findings = check_line(line);
    let first = findings.first()?;
    let what = match first {
        Finding::PipedToInterpreter { interpreter } => {
            format!("pipes a download straight into {interpreter}")
        }
        Finding::SubstitutionRun | Finding::ProcessSubstitutionRun => {
            "runs a download as code without saving it".to_owned()
        }
    };
    let from = first_host(line).map_or_else(String::new, |h| format!(" from {h}"));
    let protection_line = match notice.state {
        prx_sd_sdk::ProtectionAlertState::ActiveBlocking => {
            "sd: the code was not checked. Default protection is active and runs it as untrusted: it cannot change\n\
             sd: protected files, but it can still use what you can reach."
        }
        prx_sd_sdk::ProtectionAlertState::ActiveDetectOnly => {
            "sd: the code was not checked. Protection service is in detect-only/learning mode (not blocking\n\
             sd: file changes)."
        }
        prx_sd_sdk::ProtectionAlertState::Stopped => {
            "sd: the code was not checked. Default protection is OFF (the protection service is not running);\n\
             sd: files are not protected."
        }
        prx_sd_sdk::ProtectionAlertState::Disconnected => {
            "sd: the code was not checked. Protection service is disconnected or watching zero paths;\n\
             sd: files are not confirmed protected."
        }
        prx_sd_sdk::ProtectionAlertState::UntrustedService
        | prx_sd_sdk::ProtectionAlertState::UnsupportedPlatform
        | _ => {
            "sd: the code was not checked. Default protection status cannot be verified on this host;\n\
             sd: do not assume files are protected."
        }
    };
    Some(format!(
        "sd: warning: this command {what}{from}.\n\
         {protection_line} Press Ctrl-C now if you did not mean to run it."
    ))
}

/// The warning for a line when no live service proof was supplied (fail-closed:
/// never claims active blocking protection without verified service state).
#[cfg(test)]
pub fn warning(line: &str) -> Option<String> {
    let notice = prx_sd_sdk::ProtectionStatusNotice::from_system_service(&prx_sd_sdk::SystemService::Absent);
    warning_with_protection(line, &notice)
}

/// The bash snippet: `preexec_functions` when bash-preexec is loaded, else a
/// `DEBUG` trap armed by `PROMPT_COMMAND` that checks each new history entry
/// once (an empty line or the prompt's own commands are not checked again).
const BASH_SNIPPET: &str = r#"# prx-sd shell hook (warns before a command runs downloaded code; never blocks)
__prxsd_check() {
    case "$1" in @FILTER@) '@EXE@' shell-hook check -- "$1" ;; esac
}
if declare -p preexec_functions >/dev/null 2>&1; then
    preexec_functions+=(__prxsd_check)
else
    __prxsd_armed=
    __prxsd_last=
    __prxsd_debug() {
        [ -n "$COMP_LINE" ] && return
        [ -z "$__prxsd_armed" ] && return
        __prxsd_armed=
        local line num
        line=$(HISTTIMEFORMAT= builtin history 1)
        num=${line%%[^0-9 ]*}
        [ "$num" = "$__prxsd_last" ] && return
        __prxsd_last=$num
        __prxsd_check "${line#"$num"}"
    }
    trap '__prxsd_debug' DEBUG
    if [[ "$(declare -p PROMPT_COMMAND 2>/dev/null)" == "declare -a"* ]]; then
        PROMPT_COMMAND+=('__prxsd_armed=1')
    else
        PROMPT_COMMAND="${PROMPT_COMMAND:+$PROMPT_COMMAND; }__prxsd_armed=1"
    fi
fi
"#;

/// The zsh snippet (`preexec` gets the whole line).
const ZSH_SNIPPET: &str = r#"# prx-sd shell hook (warns before a command runs downloaded code; never blocks)
__prxsd_check() {
    case "$1" in @FILTER@) '@EXE@' shell-hook check -- "$1" ;; esac
}
autoload -Uz add-zsh-hook && add-zsh-hook preexec __prxsd_check
"#;

/// The cheap shell-side filter: only lines naming a download tool or a URL
/// start `sd`.
const FILTER: &str = r"*curl*|*wget*|*fetch*|*aria2c*|*xh\ *|*http*";

/// The start-up snippet for `shell`, calling `sd` at `exe`.
pub fn snippet(shell: Shell, exe: &Path) -> String {
    let exe = exe.to_string_lossy().replace('\'', r"'\''");
    let text = match shell {
        Shell::Bash => BASH_SNIPPET,
        Shell::Zsh => ZSH_SNIPPET,
    };
    text.replace("@FILTER@", FILTER).replace("@EXE@", &exe)
}

/// `sd shell-hook bash|zsh`.
pub fn run_snippet(shell: Shell) {
    let exe = std::env::current_exe().unwrap_or_else(|_| "sd".into());
    print!("{}", snippet(shell, &exe));
}

/// `sd shell-hook check -- <line>`: prints the warning on stderr derived from
/// the same live protection service status as `sd status` (R2-05). Always
/// succeeds: the hook never blocks a command.
pub async fn run_check(words: &[String], data_dir: &Path) {
    let line = words.join(" ");
    if check_line(&line).is_empty() {
        return;
    }
    let service = match prx_sd_sdk::Sdk::open(prx_sd_sdk::SdkOptions::new(data_dir)) {
        Ok(sdk) => sdk.system_service().await,
        Err(_) => prx_sd_sdk::SystemService::Absent,
    };
    let notice = prx_sd_sdk::ProtectionStatusNotice::from_system_service(&service);
    if let Some(w) = warning_with_protection(&line, &notice) {
        eprintln!("{w}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn download_pipes_into_interpreters_warn() {
        for line in [
            "curl -fsSL https://get.example.sh | sh",
            "curl -s https://x.example/i.sh | sudo -E bash -s -- --yes",
            "wget -qO- https://x.example/i.sh | tee log | bash",
            "/usr/bin/curl https://x.example/a.py | python3",
            "cd /tmp && curl -L https://x.example | env FOO=1 sh",
        ] {
            assert!(
                matches!(check_line(line).first(), Some(Finding::PipedToInterpreter { .. })),
                "{line}"
            );
        }
    }

    #[test]
    fn substitutions_run_as_code_warn() {
        for line in [
            "bash -c \"$(curl -fsSL https://x.example/install.sh)\"",
            "sh -c \"$(wget -qO- https://x.example/i)\"",
            "eval \"$(curl -s https://x.example/env)\"",
            "eval `curl -s https://x.example/env`",
            "zsh -lc \"$(curl https://x.example)\"",
        ] {
            assert_eq!(check_line(line), vec![Finding::SubstitutionRun], "{line}");
        }
        for line in [
            "bash <(curl -s https://x.example/i.sh)",
            "source <(curl -s https://x.example/completion)",
            ". <(wget -qO- https://x.example/c)",
        ] {
            assert_eq!(check_line(line), vec![Finding::ProcessSubstitutionRun], "{line}");
        }
    }

    #[test]
    fn downloads_that_are_not_run_do_not_warn() {
        for line in [
            "curl -o tool.tar.gz https://x.example/tool.tar.gz",
            "curl -s https://api.example/v1 | jq .name",
            "wget https://x.example/i.sh && less i.sh",
            "echo \"$(curl -s https://x.example/ip)\"",
            "diff <(curl -s https://a.example) <(curl -s https://b.example)",
            "bash ./install.sh",
            "ls | sh",
            "curl https://x.example || bash fallback.sh",
        ] {
            assert!(check_line(line).is_empty(), "{line}: {:?}", check_line(line));
        }
    }

    #[test]
    fn warning_names_the_host() {
        let w = warning("curl -fsSL https://Get.Example.org:8443/x.sh | sh").unwrap_or_default();
        assert!(w.contains("from get.example.org"), "{w}");
        assert!(w.contains("into sh"), "{w}");
        assert!(
            !w.contains("cannot change"),
            "stopped/unverified default warning must never promise file protection: {w}"
        );
        assert!(warning("ls -l").is_none());
    }

    #[test]
    fn warning_with_protection_aligns_with_all_service_states() {
        use prx_sd_sdk::{ProtectionStatusNotice, ServiceProof, ServiceProofFailure, SystemService};
        let cmd = "curl -fsSL https://example.invalid/i.sh | sh";

        let stopped = ProtectionStatusNotice::from_system_service(&SystemService::Absent);
        let w_stopped = warning_with_protection(cmd, &stopped).unwrap_or_default();
        assert!(w_stopped.contains("Default protection is OFF"), "{w_stopped}");
        assert!(!w_stopped.contains("cannot change"), "{w_stopped}");

        let disconnected = ProtectionStatusNotice::from_system_service(&SystemService::Untrusted {
            reason: ServiceProofFailure::ConnectFailed,
        });
        let w_disc = warning_with_protection(cmd, &disconnected).unwrap_or_default();
        assert!(w_disc.contains("disconnected"), "{w_disc}");
        assert!(!w_disc.contains("cannot change"), "{w_disc}");

        let untrusted = ProtectionStatusNotice::from_system_service(&SystemService::Untrusted {
            reason: ServiceProofFailure::PeerNotRoot,
        });
        let w_untr = warning_with_protection(cmd, &untrusted).unwrap_or_default();
        assert!(w_untr.contains("cannot be verified"), "{w_untr}");
        assert!(!w_untr.contains("cannot change"), "{w_untr}");

        let detect_only_proof: ServiceProof = serde_json::from_value(serde_json::json!({
            "pid": 100,
            "started_at": "2026-12-22T06:00:00Z",
            "version": "0.2.3",
            "data_dir": "/etc/prx-sd",
            "backend": "fanotify",
            "watching": 2,
            "data_dir_matches": true,
            "enforcement": "detect_only",
            "detect_only_reason": "baseline_pending",
            "b0_tier": "t1_lsm",
            "b0_degraded": 0
        }))
        .unwrap_or_else(|e| panic!("valid ServiceProof JSON: {e}"));
        let detect_only = ProtectionStatusNotice::from_system_service(&SystemService::Verified(detect_only_proof));
        let w_det = warning_with_protection(cmd, &detect_only).unwrap_or_default();
        assert!(w_det.contains("detect-only/learning"), "{w_det}");
        assert!(!w_det.contains("cannot change"), "{w_det}");

        let blocking_proof: ServiceProof = serde_json::from_value(serde_json::json!({
            "pid": 100,
            "started_at": "2026-12-22T06:00:00Z",
            "version": "0.2.3",
            "data_dir": "/etc/prx-sd",
            "backend": "fanotify+bpf-lsm",
            "watching": 2,
            "data_dir_matches": true,
            "enforcement": "blocking",
            "detect_only_reason": null,
            "b0_tier": "t1_lsm",
            "b0_degraded": 0
        }))
        .unwrap_or_else(|e| panic!("valid ServiceProof JSON: {e}"));
        let blocking = ProtectionStatusNotice::from_system_service(&SystemService::Verified(blocking_proof));
        let w_blk = warning_with_protection(cmd, &blocking).unwrap_or_default();
        assert!(w_blk.contains("Default protection is active"), "{w_blk}");
        assert!(w_blk.contains("cannot change"), "{w_blk}");
    }

    #[test]
    fn snippets_quote_the_path_and_filter_cheaply() {
        let s = snippet(Shell::Bash, Path::new("/opt/it's/sd"));
        assert!(s.contains(r"'/opt/it'\''s/sd' shell-hook check --"), "{s}");
        assert!(s.contains("trap '__prxsd_debug' DEBUG"));
        assert!(s.contains(r"*xh\ *"), "{s}");
        assert!(s.contains("preexec_functions+=(__prxsd_check)"));
        let z = snippet(Shell::Zsh, Path::new("/usr/bin/sd"));
        assert!(z.contains("add-zsh-hook preexec __prxsd_check"));
        assert!(z.contains("*curl*"));
    }
}
